using System;
using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Monitoring.Server.Services;

/// <summary>
/// Manages per-session AES-256-GCM keys derived from Authenticated ECDHE P-256 + HKDF-SHA256.
/// Thread-safe for concurrent uplink/downlink framing and zeroes key material on Dispose().
/// </summary>
public sealed class AgentSessionCryptoContext : IDisposable
{
    public const int ProtocolVersion = 2;
    public const int AesKeyBytes = 32;
    public const int IvSaltBytes = 4;
    public const int NonceBytes = 12;
    public const int TagBytes = 16;

    private static readonly JsonSerializerOptions FrameJsonOptions = new()
    {
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private readonly byte[] _keyA2S;
    private readonly byte[] _keyS2A;
    private readonly byte[] _ivSaltA2S;
    private readonly byte[] _ivSaltS2A;

    private readonly object _sendLock = new();
    private readonly object _recvLock = new();

    private ulong _sendSeq;
    private ulong _recvSeq;
    private bool _disposed;

    public string AgentId { get; }
    public string KeyId { get; }
    public string SessionId { get; }
    public DateTimeOffset CreatedAtUtc { get; }
    public DateTimeOffset ExpiresAtUtc { get; }

    public AgentSessionCryptoContext(
        string agentId,
        string keyId,
        string sessionId,
        ReadOnlySpan<byte> masterKeyMaterial,
        int ttlSeconds)
    {
        if (masterKeyMaterial.Length != 72)
            throw new ArgumentException("Master key material must be 72 bytes.", nameof(masterKeyMaterial));

        AgentId = agentId;
        KeyId = keyId;
        SessionId = sessionId;
        CreatedAtUtc = DateTimeOffset.UtcNow;
        ExpiresAtUtc = CreatedAtUtc.AddSeconds(Math.Max(60, ttlSeconds));

        _keyA2S = masterKeyMaterial.Slice(0, AesKeyBytes).ToArray();
        _keyS2A = masterKeyMaterial.Slice(AesKeyBytes, AesKeyBytes).ToArray();
        _ivSaltA2S = masterKeyMaterial.Slice(64, IvSaltBytes).ToArray();
        _ivSaltS2A = masterKeyMaterial.Slice(68, IvSaltBytes).ToArray();
    }

    public string SealDownlinkFrame(
        string messageType,
        byte[] payloadBytes,
        string compression,
        string timestampUtc)
    {
        byte[] nonce = new byte[NonceBytes];
        byte[] ciphertext = new byte[payloadBytes.Length];
        byte[] tag = new byte[TagBytes];

        ulong seq;
        lock (_sendLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _sendSeq++;
            seq = _sendSeq;

            Buffer.BlockCopy(_ivSaltS2A, 0, nonce, 0, IvSaltBytes);
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(IvSaltBytes, 8), seq);

            byte[] aad = BuildAad("S2A", messageType, AgentId, SessionId, seq, compression, timestampUtc);
            using var aes = new AesGcm(_keyS2A, TagBytes);
            aes.Encrypt(nonce, payloadBytes, ciphertext, tag, aad);
        }

        var frameObj = new
        {
            v = ProtocolVersion,
            type = messageType,
            agentId = AgentId,
            sessionId = SessionId,
            seq,
            comp = compression,
            ts = timestampUtc,
            ct = Convert.ToBase64String(ciphertext),
            tag = Convert.ToBase64String(tag)
        };

        return JsonSerializer.Serialize(frameObj, FrameJsonOptions) + "\n";
    }

    public byte[] OpenUplinkFrame(
        string messageType,
        string agentId,
        string sessionId,
        ulong seq,
        string compression,
        string timestampUtc,
        byte[] ciphertext,
        byte[] tag,
        int clockSkewSeconds)
    {
        if (!string.Equals(agentId, AgentId, StringComparison.Ordinal))
            throw new CryptographicException($"Session bound to '{AgentId}' rejected frame for '{agentId}'.");

        if (!string.Equals(sessionId, SessionId, StringComparison.Ordinal))
            throw new CryptographicException($"Frame sessionId '{sessionId}' does not match active session '{SessionId}'.");

        if (seq == 0)
            throw new CryptographicException("Session sequence must be >= 1.");

        if (tag.Length != TagBytes)
            throw new CryptographicException("Invalid AES-GCM tag length.");

        if (!DateTimeOffset.TryParse(
                timestampUtc,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out DateTimeOffset ts))
        {
            throw new InvalidDataException("Invalid frame timestampUtc.");
        }

        double skew = Math.Abs((DateTimeOffset.UtcNow - ts).TotalSeconds);
        if (skew > clockSkewSeconds)
            throw new CryptographicException($"Frame timestamp skew ({skew:F1}s) exceeds limit.");

        byte[] nonce = new byte[NonceBytes];
        byte[] plaintext = new byte[ciphertext.Length];

        lock (_recvLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (seq <= _recvSeq)
                throw new CryptographicException($"Replay/out-of-order frame rejected (seq={seq}, lastSeq={_recvSeq}).");

            Buffer.BlockCopy(_ivSaltA2S, 0, nonce, 0, IvSaltBytes);
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(IvSaltBytes, 8), seq);

            byte[] aad = BuildAad("A2S", messageType, agentId, sessionId, seq, compression, timestampUtc);

            using var aes = new AesGcm(_keyA2S, TagBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

            _recvSeq = seq;
        }

        return plaintext;
    }

    public static byte[] BuildAad(
        string direction,
        string messageType,
        string agentId,
        string sessionId,
        ulong seq,
        string compression,
        string timestampUtc)
    {
        return Encoding.UTF8.GetBytes(
            $"v2|{direction}|{messageType}|{agentId}|{sessionId}|{seq}|{compression}|{timestampUtc}");
    }

    public void Dispose()
    {
        lock (_sendLock)
        {
            lock (_recvLock)
            {
                if (_disposed)
                    return;

                _disposed = true;
                CryptographicOperations.ZeroMemory(_keyA2S);
                CryptographicOperations.ZeroMemory(_keyS2A);
                CryptographicOperations.ZeroMemory(_ivSaltA2S);
                CryptographicOperations.ZeroMemory(_ivSaltS2A);
            }
        }
    }
}
