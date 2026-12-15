using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Monitoring.Server.Configuration;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Services;

public sealed class AgentEnvelopeResult
{
    public string MessageType { get; init; } = string.Empty;
    public string AgentId { get; init; } = string.Empty;
    public string KeyId { get; init; } = string.Empty;
    public string MessageId { get; init; } = string.Empty;
    public string Compression { get; init; } = "none";
    public int CompressedBytes { get; init; }
    public int DecompressedBytes { get; init; }
    public AgentMetricDto? Metric { get; init; }
    public AgentHeartbeatDto? Heartbeat { get; init; }
    public AgentCommandAckDto? CommandAck { get; init; }
    public AgentEnrollmentAckDto? EnrollmentAck { get; init; }
    public string? ReplyPublicKeyPem { get; init; }
}

/// <summary>
/// Xử lý mật mã RSA Hybrid + Nén Zlib hai chiều giữa Monitoring.Server và Monitoring.Agent:
/// - Uplink (Agent -> Server):
///     * METRIC / HEARTBEAT / COMMAND_ACK: Verify RSA-PSS -> Decrypt RSA-OAEP -> AES-256-GCM (AAD) -> Decompress Zlib (Zip Bomb cap).
///     * REGISTER: Decrypt RSA-OAEP -> AES-256-GCM (AAD) -> Decompress -> Verify EnrollmentToken -> Verify PoP RSA-PSS -> Auto-Assign AgentId/KeyId hoặc từ chối có mã hóa.
/// - Downlink (Server -> Agent):
///     * COMMAND / REGISTER_ACK: Compress Zlib -> AES-256-GCM (AAD) -> Encrypt RSA-OAEP -> Sign RSA-PSS.
/// </summary>
public sealed class RsaHybridEnvelopeService : IDisposable
{
    private const int AesKeyBytes = 32;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;

    private const string CompressionNone = "none";
    private const string CompressionZlib = "zlib";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        MaxDepth = 32
    };

    private static readonly JsonSerializerOptions CompactJsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false
    };

    private static readonly JsonSerializerOptions CanonicalJsonOptions = new()
    {
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private readonly TcpServerOptions _options;
    private readonly AgentKeyRegistryStore _keyRegistryStore;
    private readonly IHostEnvironment _environment;
    private readonly ILogger<RsaHybridEnvelopeService> _logger;

    private readonly ConcurrentDictionary<string, CachedRsaKey> _keyCache =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenAckIds =
        new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenRegisterIds =
        new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenHeartbeatIds =
        new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenClientNonces =
        new(StringComparer.Ordinal);

    public RsaHybridEnvelopeService(
        IOptions<TcpServerOptions> options,
        AgentKeyRegistryStore keyRegistryStore,
        IHostEnvironment environment,
        ILogger<RsaHybridEnvelopeService> logger)
    {
        _options = options.Value;
        _keyRegistryStore = keyRegistryStore;
        _environment = environment;
        _logger = logger;
    }

    // =====================================================
    // UPLINK: OPEN AGENT -> SERVER ENVELOPE
    // =====================================================

    public async Task<AgentEnvelopeResult> OpenAgentEnvelopeAsync(
        string frame,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(frame))
            throw new InvalidDataException("Empty TCP frame.");

        using JsonDocument outer = JsonDocument.Parse(frame);
        string payloadBase64 = outer.RootElement.GetProperty("payload").GetString()
            ?? throw new InvalidDataException("Signed payload is missing.");
        string signatureBase64 = outer.RootElement.GetProperty("signature").GetString()
            ?? throw new InvalidDataException("Signature is missing.");

        byte[] signedBytes = Convert.FromBase64String(payloadBase64);
        byte[] signature = Convert.FromBase64String(signatureBase64);

        using JsonDocument payloadDoc = JsonDocument.Parse(signedBytes);
        JsonElement root = payloadDoc.RootElement;

        int version = root.GetProperty("version").GetInt32();
        if (version != 1)
            throw new InvalidDataException("Unsupported envelope version.");

        string direction = root.GetProperty("direction").GetString() ?? string.Empty;
        if (!string.Equals(direction, "AGENT_TO_SERVER", StringComparison.Ordinal))
            throw new InvalidDataException("Invalid uplink envelope direction.");

        string messageType = root.GetProperty("messageType").GetString() ?? string.Empty;
        bool isRegister = string.Equals(messageType, "REGISTER", StringComparison.Ordinal);
        bool isMetric = string.Equals(messageType, "METRIC", StringComparison.Ordinal);
        bool isAck = string.Equals(messageType, "COMMAND_ACK", StringComparison.Ordinal);
        bool isHeartbeat = string.Equals(messageType, "HEARTBEAT", StringComparison.Ordinal);

        if (!isRegister && !isMetric && !isAck && !isHeartbeat)
            throw new InvalidDataException("Unsupported Agent messageType.");

        string agentId = root.GetProperty("agentId").GetString() ?? string.Empty;
        string keyId = root.GetProperty("keyId").GetString() ?? string.Empty;
        string messageId = root.GetProperty("messageId").GetString() ?? string.Empty;
        string timestampText = root.GetProperty("timestampUtc").GetString() ?? string.Empty;

        bool hasCompressionField = root.TryGetProperty("compression", out JsonElement compressionElement);
        string compression = hasCompressionField
            ? (compressionElement.GetString() ?? string.Empty).Trim().ToLowerInvariant()
            : CompressionNone;

        if (compression != CompressionNone && compression != CompressionZlib)
            throw new InvalidDataException($"Unsupported envelope compression algorithm '{compression}'.");

        if (string.IsNullOrWhiteSpace(agentId) || agentId.Length > 100 ||
            string.IsNullOrWhiteSpace(keyId) || keyId.Length > 100 ||
            string.IsNullOrWhiteSpace(messageId) || messageId.Length > 100 ||
            string.IsNullOrWhiteSpace(timestampText))
        {
            throw new InvalidDataException("Envelope identity fields are missing or invalid.");
        }

        // 1. Xác thực chữ ký RSA-PSS-SHA256 TRƯỚC khi giải mã (đối với METRIC, HEARTBEAT, COMMAND_ACK)
        if (isRegister)
        {
            if (!_options.EnableAutoEnrollment)
                throw new CryptographicException("Automatic Agent enrollment is disabled on Monitoring.Server.");
        }
        else
        {
            TrustedAgentKeyOptions registration = ResolveTrustedAgentKey(agentId, keyId);

            RSAParameters agentPublicParams = await GetRsaParametersAsync(
                registration.PublicKeyPath,
                requirePrivate: false,
                cancellationToken);

            using RSA agentPublicRsa = RSA.Create();
            agentPublicRsa.ImportParameters(agentPublicParams);
            bool validSignature = agentPublicRsa.VerifyData(
                signedBytes,
                signature,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss);

            if (!validSignature)
                throw new CryptographicException("Agent RSA-PSS-SHA256 signature verification failed.");
        }

        // 2. Kiểm tra độ lệch đồng hồ (Clock Skew)
        if (!DateTimeOffset.TryParse(
                timestampText,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out DateTimeOffset envelopeTimestamp))
        {
            throw new InvalidDataException("Invalid timestampUtc in envelope.");
        }

        double skewSeconds = Math.Abs((DateTimeOffset.UtcNow - envelopeTimestamp.ToUniversalTime()).TotalSeconds);
        if (skewSeconds > Math.Max(10, _options.ClockSkewSeconds))
        {
            throw new InvalidDataException("Message timestamp is outside the allowed clock-skew window.");
        }

        // 3. Giải mã khóa phiên AES-256 bằng Server Private Key (RSA-OAEP-SHA256)
        RSAParameters serverPrivateParams = await GetRsaParametersAsync(
            _options.ServerPrivateKeyPath,
            requirePrivate: true,
            cancellationToken);

        byte[] aesKey;
        using (RSA serverPrivateRsa = RSA.Create())
        {
            serverPrivateRsa.ImportParameters(serverPrivateParams);
            byte[] encryptedKey = Convert.FromBase64String(
                root.GetProperty("encryptedSessionKey").GetString()!);

            aesKey = serverPrivateRsa.Decrypt(
                encryptedKey,
                RSAEncryptionPadding.OaepSHA256);
        }

        byte[] decryptedBytes;
        try
        {
            byte[] nonce = Convert.FromBase64String(root.GetProperty("nonce").GetString()!);
            byte[] ciphertext = Convert.FromBase64String(root.GetProperty("ciphertext").GetString()!);
            byte[] tag = Convert.FromBase64String(root.GetProperty("tag").GetString()!);
            byte[] aad = Convert.FromBase64String(root.GetProperty("aad").GetString()!);

            string expectedAadText = hasCompressionField
                ? $"{direction}|{messageType}|{keyId}|{agentId}|{messageId}|{timestampText}|{compression}"
                : $"{direction}|{messageType}|{keyId}|{agentId}|{messageId}|{timestampText}";

            byte[] expectedAad = Encoding.UTF8.GetBytes(expectedAadText);

            bool aadMatches = aad.Length == expectedAad.Length &&
                CryptographicOperations.FixedTimeEquals(aad, expectedAad);
            CryptographicOperations.ZeroMemory(expectedAad);

            if (!aadMatches)
                throw new CryptographicException("AAD does not match the signed envelope.");

            if (aesKey.Length != AesKeyBytes || nonce.Length != NonceBytes || tag.Length != TagBytes)
                throw new CryptographicException("Invalid AES-256-GCM key, nonce, or tag length.");

            decryptedBytes = new byte[ciphertext.Length];
            using var aes = new AesGcm(aesKey, TagBytes);
            aes.Decrypt(nonce, ciphertext, tag, decryptedBytes, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aesKey);
        }

        // 4. Giải nén payload SAU khi giải mã AES-GCM (có chặn Zip Bomb)
        byte[]? plaintext = null;
        try
        {
            int maxDecompressedBytes = Math.Clamp(_options.MaxDecompressedBytes, 1024, 20_971_520);
            plaintext = DecompressPayload(decryptedBytes, compression, maxDecompressedBytes);

            int compressedSize = decryptedBytes.Length;
            int decompressedSize = plaintext.Length;

            if (isRegister)
            {
                string registerReplayKey = $"{agentId}:{messageId}";
                if (!_seenRegisterIds.TryAdd(registerReplayKey, DateTimeOffset.UtcNow))
                    throw new InvalidDataException("Duplicate REGISTER request rejected (replay protection).");
                PruneSeenIdsIfNeeded(_seenRegisterIds);

                AgentEnrollmentRequestDto? enrollReq =
                    JsonSerializer.Deserialize<AgentEnrollmentRequestDto>(plaintext, JsonOptions);

                if (enrollReq is null ||
                    !string.Equals(enrollReq.AgentId, agentId, StringComparison.Ordinal) ||
                    !string.Equals(enrollReq.KeyId, keyId, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Enrollment request identity does not match signed envelope.");
                }

                _keyRegistryStore.VerifyEnrollmentToken(enrollReq.EnrollmentToken);

                if (string.IsNullOrWhiteSpace(enrollReq.AgentPublicKeyPem) ||
                    enrollReq.AgentPublicKeyPem.Length > 4096)
                {
                    throw new InvalidDataException("Enrollment request is missing a valid RSA public key PEM.");
                }

                byte[] spkiDer;
                string normalizedPem;
                using (RSA proposedPublicRsa = RSA.Create())
                {
                    proposedPublicRsa.ImportFromPem(enrollReq.AgentPublicKeyPem);

                    if (proposedPublicRsa.KeySize < 2048)
                        throw new CryptographicException("Agent RSA public key must be at least 2048 bits.");

                    bool containsPrivate = false;
                    try
                    {
                        _ = proposedPublicRsa.ExportParameters(includePrivateParameters: true);
                        containsPrivate = true;
                    }
                    catch (CryptographicException)
                    {
                        containsPrivate = false;
                    }

                    if (containsPrivate)
                        throw new CryptographicException("Enrollment must provide an RSA public key, not a private key.");

                    bool popSignatureValid = proposedPublicRsa.VerifyData(
                        signedBytes,
                        signature,
                        HashAlgorithmName.SHA256,
                        RSASignaturePadding.Pss);

                    if (!popSignatureValid)
                        throw new CryptographicException("Enrollment Proof-of-Possession RSA-PSS signature verification failed.");

                    spkiDer = proposedPublicRsa.ExportSubjectPublicKeyInfo();
                    normalizedPem = proposedPublicRsa.ExportSubjectPublicKeyInfoPem();
                }

                AgentEnrollmentAckDto ack;
                string? replyPublicKeyPem = null;

                try
                {
                    EnrollmentOutcome outcome = _keyRegistryStore.EnrollAgent(
                        enrollReq,
                        spkiDer,
                        normalizedPem);

                    ack = new AgentEnrollmentAckDto
                    {
                        RequestId = messageId,
                        AgentId = outcome.AgentId,
                        KeyId = outcome.KeyId,
                        Status = outcome.Status,
                        Message = outcome.Message,
                        EnrolledAtUtc = DateTimeOffset.UtcNow
                    };
                }
                catch (CryptographicException ex)
                {
                    ack = new AgentEnrollmentAckDto
                    {
                        RequestId = messageId,
                        AgentId = agentId,
                        KeyId = keyId,
                        Status = "REJECTED",
                        Message = ex.Message,
                        EnrolledAtUtc = DateTimeOffset.UtcNow
                    };
                    replyPublicKeyPem = normalizedPem;
                }

                return new AgentEnvelopeResult
                {
                    MessageType = "REGISTER",
                    AgentId = ack.AgentId,
                    KeyId = ack.KeyId,
                    MessageId = messageId,
                    Compression = compression,
                    CompressedBytes = compressedSize,
                    DecompressedBytes = decompressedSize,
                    EnrollmentAck = ack,
                    ReplyPublicKeyPem = replyPublicKeyPem
                };
            }

            if (isHeartbeat)
            {
                string hbReplayKey = $"{agentId}:{messageId}";
                if (!_seenHeartbeatIds.TryAdd(hbReplayKey, DateTimeOffset.UtcNow))
                    throw new InvalidDataException("Duplicate HEARTBEAT rejected (replay protection).");
                PruneSeenIdsIfNeeded(_seenHeartbeatIds);

                AgentHeartbeatDto? heartbeat = JsonSerializer.Deserialize<AgentHeartbeatDto>(plaintext, JsonOptions);
                if (heartbeat is null ||
                    !string.Equals(heartbeat.AgentId, agentId, StringComparison.Ordinal) ||
                    !string.Equals(heartbeat.MessageId, messageId, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Decrypted HEARTBEAT identity does not match signed envelope.");
                }

                if (Math.Abs((heartbeat.TimestampUtc.ToUniversalTime() - envelopeTimestamp.ToUniversalTime()).TotalMilliseconds) > 5)
                {
                    throw new InvalidDataException("HEARTBEAT timestamp does not match signed envelope.");
                }

                if (!double.IsFinite(heartbeat.IntervalSeconds) || heartbeat.IntervalSeconds < 0 ||
                    heartbeat.UptimeSeconds < 0)
                {
                    throw new InvalidDataException("HEARTBEAT contains invalid interval or uptime values.");
                }

                return new AgentEnvelopeResult
                {
                    MessageType = "HEARTBEAT",
                    AgentId = agentId,
                    KeyId = keyId,
                    MessageId = messageId,
                    Compression = compression,
                    CompressedBytes = compressedSize,
                    DecompressedBytes = decompressedSize,
                    Heartbeat = heartbeat
                };
            }

            if (isMetric)
            {
                AgentMetricDto? metric = JsonSerializer.Deserialize<AgentMetricDto>(plaintext, JsonOptions);
                if (metric is null ||
                    !string.Equals(metric.AgentId, agentId, StringComparison.Ordinal) ||
                    !string.Equals(metric.MessageId, messageId, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Decrypted metric identity does not match signed envelope.");
                }

                if (Math.Abs((metric.Timestamp.ToUniversalTime() - envelopeTimestamp.ToUniversalTime()).TotalMilliseconds) > 5)
                {
                    throw new InvalidDataException("Metric timestamp does not match signed envelope.");
                }

                NormalizeAndValidateMetric(metric);

                double savedPct = decompressedSize > 0
                    ? (1.0 - ((double)compressedSize / decompressedSize)) * 100.0
                    : 0.0;

                _logger.LogInformation(
                    "Opened METRIC from {AgentId} | compression={Compression} | {CompressedBytes}B -> {DecompressedBytes}B (saved {SavedPercent:F1}%).",
                    agentId, compression, compressedSize, decompressedSize, savedPct);

                return new AgentEnvelopeResult
                {
                    MessageType = "METRIC",
                    AgentId = agentId,
                    KeyId = keyId,
                    MessageId = messageId,
                    Compression = compression,
                    CompressedBytes = compressedSize,
                    DecompressedBytes = decompressedSize,
                    Metric = metric
                };
            }
            else
            {
                string ackReplayKey = $"{agentId}:{messageId}";
                if (!_seenAckIds.TryAdd(ackReplayKey, DateTimeOffset.UtcNow))
                {
                    throw new InvalidDataException("Duplicate COMMAND_ACK rejected (replay protection).");
                }
                PruneSeenIdsIfNeeded(_seenAckIds);

                AgentCommandAckDto? ack = JsonSerializer.Deserialize<AgentCommandAckDto>(plaintext, JsonOptions);
                if (ack is null ||
                    !string.Equals(ack.AgentId, agentId, StringComparison.Ordinal) ||
                    !string.Equals(ack.CommandId, messageId, StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Decrypted COMMAND_ACK identity does not match signed envelope.");
                }

                ack.CommandType = (ack.CommandType ?? string.Empty).Trim().ToUpperInvariant();
                ack.Status = (ack.Status ?? "FAILED").Trim().ToUpperInvariant();
                ack.Message = (ack.Message ?? string.Empty).Trim();
                if (ack.Message.Length > 1000)
                    ack.Message = ack.Message[..1000];

                return new AgentEnvelopeResult
                {
                    MessageType = "COMMAND_ACK",
                    AgentId = agentId,
                    KeyId = keyId,
                    MessageId = messageId,
                    Compression = compression,
                    CompressedBytes = compressedSize,
                    DecompressedBytes = decompressedSize,
                    CommandAck = ack
                };
            }
        }
        finally
        {
            if (plaintext != null && !ReferenceEquals(plaintext, decryptedBytes))
                CryptographicOperations.ZeroMemory(plaintext);

            CryptographicOperations.ZeroMemory(decryptedBytes);
        }
    }

    // =====================================================
    // DOWNLINK: SEAL SERVER -> AGENT ENVELOPE (COMPRESS -> ENCRYPT -> SIGN)
    // =====================================================

    public Task<string> SealServerCommandAsync(
        AgentCommandDto command,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);

        if (string.IsNullOrWhiteSpace(command.AgentId) ||
            string.IsNullOrWhiteSpace(command.CommandId) ||
            string.IsNullOrWhiteSpace(command.CommandType))
        {
            throw new ArgumentException("CommandId, AgentId, and CommandType are required.");
        }

        DateTimeOffset utcTime = command.IssuedAtUtc.ToUniversalTime();
        string timestampText = utcTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        command.IssuedAtUtc = DateTimeOffset.Parse(timestampText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

        return SealServerEnvelopeAsync(
            messageType: "COMMAND",
            agentId: command.AgentId,
            messageId: command.CommandId,
            timestampText: timestampText,
            body: command,
            cancellationToken: cancellationToken);
    }

    public Task<string> SealServerEnrollmentAckAsync(
        AgentEnrollmentAckDto ack,
        CancellationToken cancellationToken,
        string? overrideAgentPublicKeyPem = null)
    {
        ArgumentNullException.ThrowIfNull(ack);

        DateTimeOffset utcTime = ack.EnrolledAtUtc.ToUniversalTime();
        string timestampText = utcTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        ack.EnrolledAtUtc = DateTimeOffset.Parse(timestampText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

        return SealServerEnvelopeAsync(
            messageType: "REGISTER_ACK",
            agentId: ack.AgentId,
            messageId: ack.RequestId,
            timestampText: timestampText,
            body: ack,
            cancellationToken: cancellationToken,
            overrideAgentPublicKeyPem: overrideAgentPublicKeyPem);
    }

    private async Task<string> SealServerEnvelopeAsync<T>(
        string messageType,
        string agentId,
        string messageId,
        string timestampText,
        T body,
        CancellationToken cancellationToken,
        string? overrideAgentPublicKeyPem = null)
    {
        RSAParameters agentPublicParams;
        if (!string.IsNullOrWhiteSpace(overrideAgentPublicKeyPem))
        {
            using RSA tempRsa = RSA.Create();
            tempRsa.ImportFromPem(overrideAgentPublicKeyPem);
            agentPublicParams = tempRsa.ExportParameters(includePrivateParameters: false);
        }
        else
        {
            if (!_keyRegistryStore.TryGetAgentKey(agentId, out TrustedAgentKeyOptions? registration) || registration == null)
            {
                throw new CryptographicException(
                    $"Agent '{agentId}' is not registered in the trusted key registry.");
            }

            if (!registration.Enabled)
                throw new CryptographicException($"Agent '{agentId}' key is disabled.");

            if (registration.ValidUntilUtc.HasValue && registration.ValidUntilUtc.Value <= DateTimeOffset.UtcNow)
                throw new CryptographicException($"Agent '{agentId}' key has expired.");

            agentPublicParams = await GetRsaParametersAsync(
                registration.PublicKeyPath,
                requirePrivate: false,
                cancellationToken);
        }

        RSAParameters serverPrivateParams = await GetRsaParametersAsync(
            _options.ServerPrivateKeyPath,
            requirePrivate: true,
            cancellationToken);

        string direction = "SERVER_TO_AGENT";
        string serverKeyId = string.IsNullOrWhiteSpace(_options.ServerKeyId) ? "server-v1" : _options.ServerKeyId.Trim();

        byte[] aesKey = new byte[AesKeyBytes];
        byte[] nonce = new byte[NonceBytes];
        byte[] tag = new byte[TagBytes];
        byte[] rawPlaintext = JsonSerializer.SerializeToUtf8Bytes(body, CompactJsonOptions);

        // 1. Nén Zlib TRƯỚC khi mã hóa AES-256-GCM (nếu bật và nén có lợi về kích thước)
        (byte[] payloadBytes, string compression) = CompressPayload(rawPlaintext);

        byte[] ciphertext = new byte[payloadBytes.Length];
        byte[] aad = Encoding.UTF8.GetBytes(
            $"{direction}|{messageType}|{serverKeyId}|{agentId}|{messageId}|{timestampText}|{compression}");

        try
        {
            RandomNumberGenerator.Fill(aesKey);
            RandomNumberGenerator.Fill(nonce);

            // 2. Mã hóa payload đã nén bằng AES-256-GCM + AAD (ràng buộc cả thuật toán nén)
            using (var aes = new AesGcm(aesKey, TagBytes))
            {
                aes.Encrypt(nonce, payloadBytes, ciphertext, tag, aad);
            }

            // 3. Mã hóa khóa phiên AES bằng Agent Public Key (RSA-OAEP-SHA256)
            byte[] encryptedSessionKey;
            using (RSA agentPublicRsa = RSA.Create())
            {
                agentPublicRsa.ImportParameters(agentPublicParams);
                encryptedSessionKey = agentPublicRsa.Encrypt(
                    aesKey,
                    RSAEncryptionPadding.OaepSHA256);
            }

            // 4. Tạo phong bì chuẩn (khóa sắp xếp theo alphabet giống Python sort_keys=True)
            var signedPayload = new SortedDictionary<string, object>(StringComparer.Ordinal)
            {
                ["aad"] = Convert.ToBase64String(aad),
                ["agentId"] = agentId,
                ["ciphertext"] = Convert.ToBase64String(ciphertext),
                ["compression"] = compression,
                ["direction"] = direction,
                ["encryptedSessionKey"] = Convert.ToBase64String(encryptedSessionKey),
                ["keyId"] = serverKeyId,
                ["messageId"] = messageId,
                ["messageType"] = messageType,
                ["nonce"] = Convert.ToBase64String(nonce),
                ["tag"] = Convert.ToBase64String(tag),
                ["timestampUtc"] = timestampText,
                ["version"] = 1
            };

            byte[] canonicalBytes = JsonSerializer.SerializeToUtf8Bytes(signedPayload, CompactJsonOptions);

            // 5. Ký phong bì bằng Server Private Key (RSA-PSS-SHA256)
            byte[] signature;
            using (RSA serverPrivateRsa = RSA.Create())
            {
                serverPrivateRsa.ImportParameters(serverPrivateParams);
                signature = serverPrivateRsa.SignData(
                    canonicalBytes,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pss);
            }

            string frameJson = JsonSerializer.Serialize(
                new
                {
                    payload = Convert.ToBase64String(canonicalBytes),
                    signature = Convert.ToBase64String(signature)
                },
                CompactJsonOptions);

            return frameJson + "\n";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aesKey);
            if (!ReferenceEquals(payloadBytes, rawPlaintext))
                CryptographicOperations.ZeroMemory(payloadBytes);
            CryptographicOperations.ZeroMemory(rawPlaintext);
        }
    }

    // =====================================================
    // PAYLOAD COMPRESSION (ZLIB RFC 1950 + ZIP BOMB PROTECTION)
    // =====================================================

    private (byte[] Data, string Algorithm) CompressPayload(byte[] rawBytes)
    {
        int minBytes = Math.Max(0, _options.CompressionMinBytes);
        if (!_options.EnableCompression || rawBytes.Length < minBytes)
            return (rawBytes, CompressionNone);

        using var output = new MemoryStream();
        using (var zlib = new ZLibStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(rawBytes, 0, rawBytes.Length);
        }

        if (output.Length < rawBytes.Length)
            return (output.ToArray(), CompressionZlib);

        return (rawBytes, CompressionNone);
    }

    private static byte[] DecompressPayload(
        byte[] decryptedBytes,
        string compression,
        int maxDecompressedBytes)
    {
        if (string.Equals(compression, CompressionNone, StringComparison.Ordinal))
        {
            if (decryptedBytes.Length > maxDecompressedBytes)
                throw new InvalidDataException($"Decrypted payload exceeds MaxDecompressedBytes ({maxDecompressedBytes}).");

            return decryptedBytes;
        }

        if (!string.Equals(compression, CompressionZlib, StringComparison.Ordinal))
            throw new InvalidDataException($"Unsupported compression algorithm '{compression}'.");

        if (decryptedBytes.Length == 0)
            throw new InvalidDataException("Compressed zlib payload cannot be empty.");

        try
        {
            using var input = new MemoryStream(decryptedBytes, writable: false);
            using var zlib = new ZLibStream(input, CompressionMode.Decompress);
            using var output = new MemoryStream();

            byte[] buffer = new byte[8192];
            int totalRead = 0;
            int bytesRead;

            while ((bytesRead = zlib.Read(buffer, 0, buffer.Length)) > 0)
            {
                totalRead += bytesRead;
                if (totalRead > maxDecompressedBytes)
                {
                    throw new InvalidDataException(
                        $"Decompressed payload exceeds MaxDecompressedBytes ({maxDecompressedBytes}) - possible zip bomb.");
                }

                output.Write(buffer, 0, bytesRead);
            }

            return output.ToArray();
        }
        catch (InvalidDataException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new InvalidDataException($"Zlib decompression failed: {ex.Message}", ex);
        }
    }

    // =====================================================
    // VALIDATE STARTUP KEY CONFIGURATION & CACHE EVICTION
    // =====================================================

    public void ValidateStartupConfiguration()
    {
        string serverKeyPath = ResolvePath(_options.ServerPrivateKeyPath);
        if (!File.Exists(serverKeyPath))
        {
            _logger.LogWarning(
                "Server RSA private key not found at {Path}. Provision keys/server_private.pem and Monitoring.Agent/keys/server_public.pem before connecting Agents.",
                serverKeyPath);
        }

        if (_options.EnableAutoEnrollment)
        {
            _logger.LogInformation(
                "Auto-Enrollment via Enrollment Token is ENABLED (dynamic registry: {Path}).",
                _options.DynamicRegistryPath);
        }

        _logger.LogInformation(
            "Payload Compression: {Status} (MinBytes={MinBytes}, MaxDecompressedBytes={MaxBytes}).",
            _options.EnableCompression ? "ZLIB" : "OFF",
            _options.CompressionMinBytes,
            _options.MaxDecompressedBytes);
    }

    public void EvictKeyFromCache(string? configuredOrFullPath)
    {
        if (string.IsNullOrWhiteSpace(configuredOrFullPath))
            return;

        string fullPath = ResolvePath(configuredOrFullPath);
        if (_keyCache.TryRemove(fullPath, out CachedRsaKey? removed) && removed.HasPrivate)
        {
            ClearArray(removed.Parameters.D);
            ClearArray(removed.Parameters.DP);
            ClearArray(removed.Parameters.DQ);
            ClearArray(removed.Parameters.InverseQ);
            ClearArray(removed.Parameters.P);
            ClearArray(removed.Parameters.Q);
        }
    }

    // =====================================================
    // KEY REGISTRY & CACHED PEM LOADER
    // =====================================================

    private TrustedAgentKeyOptions ResolveTrustedAgentKey(string agentId, string keyId)
    {
        if (!_keyRegistryStore.TryGetAgentKey(agentId, out TrustedAgentKeyOptions? registration) || registration == null)
        {
            throw new CryptographicException(
                $"Agent '{agentId}' is not present in the trusted public-key registry.");
        }

        if (!registration.Enabled)
            throw new CryptographicException($"Agent '{agentId}' key has been revoked or disabled.");

        if (registration.ValidUntilUtc.HasValue && registration.ValidUntilUtc.Value <= DateTimeOffset.UtcNow)
            throw new CryptographicException($"Agent '{agentId}' key has expired.");

        if (!string.Equals(keyId, registration.KeyId, StringComparison.Ordinal))
            throw new CryptographicException($"Agent '{agentId}' KeyId does not match the trusted key registry.");

        if (string.IsNullOrWhiteSpace(registration.PublicKeyPath))
            throw new CryptographicException($"Agent '{agentId}' has no PublicKeyPath configured.");

        return registration;
    }

    private async Task<RSAParameters> GetRsaParametersAsync(
        string configuredPath,
        bool requirePrivate,
        CancellationToken cancellationToken)
    {
        string fullPath = ResolvePath(configuredPath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException(
                $"RSA PEM key file not found: {fullPath}. Run Monitoring.Agent/generate_dev_keys.py first.",
                fullPath);
        }

        DateTime lastWriteUtc = File.GetLastWriteTimeUtc(fullPath);
        if (_keyCache.TryGetValue(fullPath, out CachedRsaKey? cached) &&
            cached.LastWriteTimeUtc == lastWriteUtc &&
            cached.HasPrivate == requirePrivate)
        {
            return cached.Parameters;
        }

        string pem = await File.ReadAllTextAsync(fullPath, cancellationToken);
        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(pem);

        RSAParameters parameters;
        try
        {
            parameters = rsa.ExportParameters(includePrivateParameters: requirePrivate);
        }
        catch (CryptographicException ex) when (requirePrivate)
        {
            throw new CryptographicException(
                $"Key file '{fullPath}' does not contain a valid RSA private key.", ex);
        }

        var entry = new CachedRsaKey(lastWriteUtc, requirePrivate, parameters);
        _keyCache[fullPath] = entry;
        return entry.Parameters;
    }

    private string ResolvePath(string configuredPath)
    {
        if (Path.IsPathRooted(configuredPath))
            return Path.GetFullPath(configuredPath);

        return Path.GetFullPath(Path.Combine(_environment.ContentRootPath, configuredPath));
    }

    // =====================================================
    // METRIC VALIDATION
    // =====================================================

    private static void NormalizeAndValidateMetric(AgentMetricDto metric)
    {
        metric.Disks ??= new List<DiskMetricDto>();
        metric.Services ??= new List<ServiceMetricDto>();
        metric.NetworkInterfaces ??= new List<NetworkInterfaceMetricDto>();
        metric.TopProcesses ??= new List<ProcessMetricDto>();

        if (string.IsNullOrWhiteSpace(metric.AgentId) || metric.AgentId.Length > 100 ||
            string.IsNullOrWhiteSpace(metric.SessionId) || metric.SessionId.Length > 100 ||
            string.IsNullOrWhiteSpace(metric.MessageId) || metric.MessageId.Length > 100 ||
            string.IsNullOrWhiteSpace(metric.Hostname) || metric.Hostname.Length > 255 ||
            string.IsNullOrWhiteSpace(metric.IpAddress) || metric.IpAddress.Length > 100 ||
            string.IsNullOrWhiteSpace(metric.OperatingSystem) || metric.OperatingSystem.Length > 100 ||
            string.IsNullOrWhiteSpace(metric.OsVersion) || metric.OsVersion.Length > 255 ||
            string.IsNullOrWhiteSpace(metric.DiskPath) || metric.DiskPath.Length > 500 ||
            metric.Sequence <= 0 || metric.Timestamp == default ||
            metric.RamTotalBytes <= 0 || metric.RamAvailableBytes < 0 ||
            metric.RamAvailableBytes > metric.RamTotalBytes)
        {
            throw new InvalidDataException("Telemetry identity, RAM, or sequence fields are invalid.");
        }

        if (!FinitePercent(metric.CpuUsage) || !FinitePercent(metric.RamUsage) ||
            !FinitePercent(metric.PacketLossPercent) ||
            (metric.DiskUsage.HasValue && !FinitePercent(metric.DiskUsage.Value)) ||
            !FiniteNonNegative(metric.NetworkUploadBytesPerSecond) ||
            !FiniteNonNegative(metric.NetworkDownloadBytesPerSecond) ||
            (metric.NetworkLatencyMs.HasValue && !FiniteNonNegative(metric.NetworkLatencyMs.Value)))
        {
            throw new InvalidDataException("Telemetry contains invalid percentage, rate, or latency values.");
        }

        if (metric.Disks.Count > 100 || metric.Services.Count > 100 ||
            metric.NetworkInterfaces.Count > 100 || metric.TopProcesses.Count > 50)
        {
            throw new InvalidDataException("Telemetry collection exceeds maximum item count.");
        }

        foreach (var disk in metric.Disks)
        {
            if (disk is null)
                throw new InvalidDataException("Disk entry cannot be null.");

            disk.Path = disk.Path?.Trim() ?? string.Empty;
            disk.Device = string.IsNullOrWhiteSpace(disk.Device) ? disk.Path : disk.Device.Trim();

            if (string.IsNullOrWhiteSpace(disk.Path) || disk.Path.Length > 500 ||
                disk.Device.Length > 500 ||
                !FinitePercent(disk.UsagePercent) ||
                disk.TotalBytes < 0 || disk.UsedBytes < 0 || disk.FreeBytes < 0)
            {
                throw new InvalidDataException("Telemetry contains invalid disk values.");
            }
        }

        foreach (var svc in metric.Services)
        {
            if (svc is null)
                throw new InvalidDataException("Service entry cannot be null.");

            svc.Name = svc.Name?.Trim() ?? string.Empty;
            svc.Host = svc.Host?.Trim() ?? string.Empty;
            svc.Status = svc.Status?.Trim().ToUpperInvariant() ?? string.Empty;

            if (string.IsNullOrWhiteSpace(svc.Name) || svc.Name.Length > 200 ||
                string.IsNullOrWhiteSpace(svc.Host) || svc.Host.Length > 255 ||
                svc.Port is < 1 or > 65535 ||
                (svc.Status != "UP" && svc.Status != "DOWN" && svc.Status != "DEGRADED" && svc.Status != "UNKNOWN") ||
                !double.IsFinite(svc.ResponseTimeMs) || svc.ResponseTimeMs < -1)
            {
                throw new InvalidDataException("Telemetry contains invalid service values.");
            }
        }

        foreach (var iface in metric.NetworkInterfaces)
        {
            if (iface is null || string.IsNullOrWhiteSpace(iface.Name) || iface.Name.Length > 255 ||
                !FiniteNonNegative(iface.UploadBytesPerSecond) ||
                !FiniteNonNegative(iface.DownloadBytesPerSecond))
            {
                throw new InvalidDataException("Telemetry contains invalid network interface values.");
            }
        }

        foreach (var proc in metric.TopProcesses)
        {
            if (proc is null || proc.Pid < 0 || string.IsNullOrWhiteSpace(proc.Name) || proc.Name.Length > 255 ||
                !FiniteNonNegative(proc.CpuPercent) || !FiniteNonNegative(proc.MemoryPercent) || proc.MemoryBytes < 0)
            {
                throw new InvalidDataException("Telemetry contains invalid process values.");
            }
        }
    }

    private static bool FinitePercent(double value) => double.IsFinite(value) && value >= 0 && value <= 100;
    private static bool FiniteNonNegative(double value) => double.IsFinite(value) && value >= 0;

    private static void PruneSeenIdsIfNeeded(ConcurrentDictionary<string, DateTimeOffset> cache)
    {
        if (cache.Count <= 2000)
            return;

        DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddMinutes(-10);
        foreach (var item in cache)
        {
            if (item.Value < cutoff)
                cache.TryRemove(item.Key, out _);
        }
    }

    // =====================================================
    // PROTOCOL V2: AUTHENTICATED ECDHE P-256 HANDSHAKE & SESSION CRYPTO
    // =====================================================

    public async Task<(AgentSessionCryptoContext SessionContext, string HelloAckFrame, string AgentId, string KeyId, string SessionId)>
        ProcessHelloHandshakeAsync(
            string frame,
            string? boundAgentId,
            CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(frame))
            throw new InvalidDataException("Empty HELLO frame.");

        using JsonDocument doc = JsonDocument.Parse(frame);
        JsonElement root = doc.RootElement;

        if (!root.TryGetProperty("v", out JsonElement vElem) || vElem.GetInt32() != 2)
            throw new InvalidDataException("Unsupported HELLO protocol version.");

        string type = root.GetProperty("type").GetString() ?? string.Empty;
        if (!string.Equals(type, "HELLO", StringComparison.Ordinal))
            throw new InvalidDataException($"Expected HELLO frame, got '{type}'.");

        string agentId = root.GetProperty("agentId").GetString() ?? string.Empty;
        string keyId = root.GetProperty("keyId").GetString() ?? string.Empty;
        string sessionId = root.GetProperty("sessionId").GetString() ?? string.Empty;
        string clientNonceB64 = root.GetProperty("clientNonce").GetString() ?? string.Empty;
        string clientEcdhePubB64 = root.GetProperty("clientEcdhePub").GetString() ?? string.Empty;
        string timestampText = root.GetProperty("timestampUtc").GetString() ?? string.Empty;
        string signatureB64 = root.GetProperty("signature").GetString() ?? string.Empty;

        if (string.IsNullOrWhiteSpace(agentId) || agentId.Length > 100 ||
            string.IsNullOrWhiteSpace(keyId) || keyId.Length > 100 ||
            string.IsNullOrWhiteSpace(sessionId) || sessionId.Length > 100 ||
            string.IsNullOrWhiteSpace(clientNonceB64) ||
            string.IsNullOrWhiteSpace(clientEcdhePubB64) ||
            string.IsNullOrWhiteSpace(timestampText) ||
            string.IsNullOrWhiteSpace(signatureB64))
        {
            throw new InvalidDataException("HELLO identity or crypto fields are missing.");
        }

        if (boundAgentId != null && !string.Equals(boundAgentId, agentId, StringComparison.Ordinal))
            throw new CryptographicException($"Connection bound to '{boundAgentId}' attempted HELLO as '{agentId}'.");

        if (!DateTimeOffset.TryParse(
                timestampText,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out DateTimeOffset clientTime))
        {
            throw new InvalidDataException("Invalid HELLO timestampUtc.");
        }

        double skew = Math.Abs((DateTimeOffset.UtcNow - clientTime).TotalSeconds);
        if (skew > _options.ClockSkewSeconds)
            throw new CryptographicException($"HELLO timestamp skew ({skew:F1}s) exceeds limit.");

        byte[] clientNonce = Convert.FromBase64String(clientNonceB64);
        if (clientNonce.Length != 16)
            throw new InvalidDataException("clientNonce must be 16 bytes.");

        string nonceKey = $"{agentId}:{clientNonceB64}";
        if (!_seenClientNonces.TryAdd(nonceKey, DateTimeOffset.UtcNow))
            throw new CryptographicException("Duplicate HELLO clientNonce rejected (replay protection).");
        PruneSeenIdsIfNeeded(_seenClientNonces);

        byte[] clientPubSpki = Convert.FromBase64String(clientEcdhePubB64);
        byte[] signature = Convert.FromBase64String(signatureB64);

        var helloBody = new SortedDictionary<string, object>(StringComparer.Ordinal)
        {
            ["agentId"] = agentId,
            ["clientEcdhePub"] = clientEcdhePubB64,
            ["clientNonce"] = clientNonceB64,
            ["keyId"] = keyId,
            ["sessionId"] = sessionId,
            ["timestampUtc"] = timestampText,
            ["type"] = "HELLO",
            ["v"] = 2
        };
        byte[] canonicalHello = JsonSerializer.SerializeToUtf8Bytes(helloBody, CanonicalJsonOptions);

        TrustedAgentKeyOptions agentReg = ResolveTrustedAgentKey(agentId, keyId);
        RSAParameters agentPubParams = await GetRsaParametersAsync(
            agentReg.PublicKeyPath, requirePrivate: false, cancellationToken);

        using (RSA agentRsa = RSA.Create())
        {
            agentRsa.ImportParameters(agentPubParams);
            if (!agentRsa.VerifyData(canonicalHello, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
                throw new CryptographicException($"HELLO RSA-PSS signature verification failed for Agent '{agentId}'.");
        }

        using ECDiffieHellman clientEcdh = ECDiffieHellman.Create();
        try
        {
            clientEcdh.ImportSubjectPublicKeyInfo(clientPubSpki, out int bytesRead);
            if (bytesRead != clientPubSpki.Length)
                throw new CryptographicException("Trailing bytes in clientEcdhePub SPKI.");
            ECParameters clientParams = clientEcdh.ExportParameters(false);
            if (clientParams.Curve.Oid?.Value != "1.2.840.10045.3.1.7")
                throw new CryptographicException("clientEcdhePub must use NIST P-256 (secp256r1).");
        }
        catch (CryptographicException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new CryptographicException($"Invalid clientEcdhePub SPKI key: {ex.Message}", ex);
        }

        using ECDiffieHellman serverEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] serverPubSpki = serverEcdh.PublicKey.ExportSubjectPublicKeyInfo();
        byte[] serverNonce = RandomNumberGenerator.GetBytes(16);
        string serverNonceB64 = Convert.ToBase64String(serverNonce);
        string serverPubB64 = Convert.ToBase64String(serverPubSpki);
        string serverTs = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        int ttlSeconds = Math.Max(60, _options.SessionTtlSeconds);

        var helloAckBody = new SortedDictionary<string, object>(StringComparer.Ordinal)
        {
            ["agentId"] = agentId,
            ["serverEcdhePub"] = serverPubB64,
            ["serverNonce"] = serverNonceB64,
            ["sessionId"] = sessionId,
            ["timestampUtc"] = serverTs,
            ["ttlSeconds"] = ttlSeconds,
            ["type"] = "HELLO_ACK",
            ["v"] = 2
        };
        byte[] canonicalHelloAck = JsonSerializer.SerializeToUtf8Bytes(helloAckBody, CanonicalJsonOptions);

        byte[] transcriptInput = new byte[canonicalHello.Length + canonicalHelloAck.Length];
        Buffer.BlockCopy(canonicalHello, 0, transcriptInput, 0, canonicalHello.Length);
        Buffer.BlockCopy(canonicalHelloAck, 0, transcriptInput, canonicalHello.Length, canonicalHelloAck.Length);
        byte[] transcriptHash = SHA256.HashData(transcriptInput);

        RSAParameters serverPrivParams = await GetRsaParametersAsync(
            _options.ServerPrivateKeyPath, requirePrivate: true, cancellationToken);
        byte[] serverSig;
        using (RSA serverRsa = RSA.Create())
        {
            serverRsa.ImportParameters(serverPrivParams);
            serverSig = serverRsa.SignData(transcriptHash, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }

        helloAckBody["signature"] = Convert.ToBase64String(serverSig);
        string helloAckFrame = JsonSerializer.Serialize(helloAckBody, CanonicalJsonOptions) + "\n";

        byte[] sharedSecret = serverEcdh.DeriveRawSecretAgreement(clientEcdh.PublicKey);
        byte[] salt = new byte[clientNonce.Length + serverNonce.Length];
        Buffer.BlockCopy(clientNonce, 0, salt, 0, clientNonce.Length);
        Buffer.BlockCopy(serverNonce, 0, salt, clientNonce.Length, serverNonce.Length);

        byte[] infoPrefix = Encoding.UTF8.GetBytes($"Nhóm 1 - Đề tài 1-Session-v2|{agentId}|{sessionId}");
        byte[] info = new byte[infoPrefix.Length + transcriptHash.Length];
        Buffer.BlockCopy(infoPrefix, 0, info, 0, infoPrefix.Length);
        Buffer.BlockCopy(transcriptHash, 0, info, infoPrefix.Length, transcriptHash.Length);

        byte[] master = new byte[72];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, master, salt, info);
            var sessionCtx = new AgentSessionCryptoContext(agentId, keyId, sessionId, master, ttlSeconds);
            return (sessionCtx, helloAckFrame, agentId, keyId, sessionId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            CryptographicOperations.ZeroMemory(master);
        }
    }

    public AgentEnvelopeResult OpenSessionFrame(
        AgentSessionCryptoContext session,
        string frame)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (string.IsNullOrWhiteSpace(frame))
            throw new InvalidDataException("Empty session frame.");

        using JsonDocument doc = JsonDocument.Parse(frame);
        JsonElement root = doc.RootElement;

        if (!root.TryGetProperty("v", out JsonElement vElem) || vElem.GetInt32() != 2)
            throw new InvalidDataException("Unsupported session frame version.");

        string messageType = root.GetProperty("type").GetString() ?? string.Empty;
        bool isMetric = string.Equals(messageType, "METRIC", StringComparison.Ordinal);
        bool isHeartbeat = string.Equals(messageType, "HEARTBEAT", StringComparison.Ordinal);
        bool isAck = string.Equals(messageType, "COMMAND_ACK", StringComparison.Ordinal);
        if (!isMetric && !isHeartbeat && !isAck)
            throw new InvalidDataException($"Unsupported v2 uplink messageType '{messageType}'.");

        string agentId = root.GetProperty("agentId").GetString() ?? string.Empty;
        string sessionId = root.GetProperty("sessionId").GetString() ?? string.Empty;
        ulong seq = root.GetProperty("seq").GetUInt64();
        string comp = (root.GetProperty("comp").GetString() ?? CompressionNone).Trim().ToLowerInvariant();
        string ts = root.GetProperty("ts").GetString() ?? string.Empty;
        byte[] ct = Convert.FromBase64String(root.GetProperty("ct").GetString() ?? string.Empty);
        byte[] tag = Convert.FromBase64String(root.GetProperty("tag").GetString() ?? string.Empty);

        if (comp != CompressionNone && comp != CompressionZlib)
            throw new InvalidDataException($"Unsupported compression '{comp}'.");

        byte[] decryptedBytes = session.OpenUplinkFrame(
            messageType, agentId, sessionId, seq, comp, ts, ct, tag, _options.ClockSkewSeconds);

        byte[]? plaintext = null;
        try
        {
            plaintext = DecompressPayload(decryptedBytes, comp, _options.MaxDecompressedBytes);
            int compressedSize = decryptedBytes.Length;
            int decompressedSize = plaintext.Length;

            if (isMetric)
            {
                AgentMetricDto metric = JsonSerializer.Deserialize<AgentMetricDto>(plaintext, JsonOptions)
                    ?? throw new InvalidDataException("Decrypted METRIC JSON is null.");
                if (!string.Equals(metric.AgentId, agentId, StringComparison.Ordinal))
                    throw new InvalidDataException("METRIC AgentId mismatch.");
                NormalizeAndValidateMetric(metric);
                return new AgentEnvelopeResult
                {
                    MessageType = messageType,
                    AgentId = agentId,
                    KeyId = session.KeyId,
                    MessageId = metric.MessageId,
                    Compression = comp,
                    CompressedBytes = compressedSize,
                    DecompressedBytes = decompressedSize,
                    Metric = metric
                };
            }

            if (isHeartbeat)
            {
                AgentHeartbeatDto hb = JsonSerializer.Deserialize<AgentHeartbeatDto>(plaintext, JsonOptions)
                    ?? throw new InvalidDataException("Decrypted HEARTBEAT JSON is null.");
                if (!string.Equals(hb.AgentId, agentId, StringComparison.Ordinal))
                    throw new InvalidDataException("HEARTBEAT AgentId mismatch.");
                return new AgentEnvelopeResult
                {
                    MessageType = messageType,
                    AgentId = agentId,
                    KeyId = session.KeyId,
                    MessageId = hb.MessageId,
                    Compression = comp,
                    CompressedBytes = compressedSize,
                    DecompressedBytes = decompressedSize,
                    Heartbeat = hb
                };
            }

            AgentCommandAckDto ack = JsonSerializer.Deserialize<AgentCommandAckDto>(plaintext, JsonOptions)
                ?? throw new InvalidDataException("Decrypted COMMAND_ACK JSON is null.");
            if (!string.Equals(ack.AgentId, agentId, StringComparison.Ordinal))
                throw new InvalidDataException("COMMAND_ACK AgentId mismatch.");
            return new AgentEnvelopeResult
            {
                MessageType = messageType,
                AgentId = agentId,
                KeyId = session.KeyId,
                MessageId = ack.CommandId,
                Compression = comp,
                CompressedBytes = compressedSize,
                DecompressedBytes = decompressedSize,
                CommandAck = ack
            };
        }
        finally
        {
            if (plaintext != null && !ReferenceEquals(plaintext, decryptedBytes))
                CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(decryptedBytes);
        }
    }

    public string SealSessionCommand(
        AgentSessionCryptoContext session,
        AgentCommandDto command)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(command);

        DateTimeOffset utcTime = command.IssuedAtUtc.ToUniversalTime();
        string timestampText = utcTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        command.IssuedAtUtc = DateTimeOffset.Parse(timestampText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

        byte[] rawBytes = JsonSerializer.SerializeToUtf8Bytes(command, CompactJsonOptions);
        (byte[] payloadBytes, string compression) = CompressPayload(rawBytes);

        return session.SealDownlinkFrame("COMMAND", payloadBytes, compression, timestampText);
    }

    public void Dispose()
    {
        foreach (var entry in _keyCache.Values)
        {
            if (entry.HasPrivate)
            {
                ClearArray(entry.Parameters.D);
                ClearArray(entry.Parameters.DP);
                ClearArray(entry.Parameters.DQ);
                ClearArray(entry.Parameters.InverseQ);
                ClearArray(entry.Parameters.P);
                ClearArray(entry.Parameters.Q);
            }
        }
        _keyCache.Clear();
    }

    private static void ClearArray(byte[]? data)
    {
        if (data != null)
            CryptographicOperations.ZeroMemory(data);
    }

    private sealed record CachedRsaKey(
        DateTime LastWriteTimeUtc,
        bool HasPrivate,
        RSAParameters Parameters);
}
