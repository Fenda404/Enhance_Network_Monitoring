using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Monitoring.Server.Configuration;
using Monitoring.Server.Services;
using Monitoring.Shared;
using Monitoring.Shared.DTOs;
using Xunit;

namespace Monitoring.Tests;

public sealed class ProtocolAndSecurityTests : IDisposable
{
    private readonly string _tempDir;
    private readonly RSA _serverRsa;
    private readonly RSA _agentRsa;
    private readonly RsaHybridEnvelopeService _envelopeService;
    private readonly JsonSerializerOptions _canonicalJson = new()
    {
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public ProtocolAndSecurityTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "Nhom1DeTai1Tests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);

        _serverRsa = RSA.Create(3072);
        _agentRsa = RSA.Create(3072);

        string serverPriv = Path.Combine(_tempDir, "server_private.pem");
        string agentPub = Path.Combine(_tempDir, "agent_public.pem");
        File.WriteAllText(serverPriv, _serverRsa.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(agentPub, _agentRsa.ExportSubjectPublicKeyInfoPem());

        var options = Options.Create(new TcpServerOptions
        {
            ServerKeyId = "server-v1",
            ServerPrivateKeyPath = serverPriv,
            DynamicRegistryPath = Path.Combine(_tempDir, "enrolled_agents.json"),
            EnableAutoEnrollment = false,
            EnableCompression = true,
            CompressionMinBytes = 256,
            MaxDecompressedBytes = 4 * 1024 * 1024,
            ClockSkewSeconds = 300,
            SessionTtlSeconds = 900,
            AgentKeyRegistry = new Dictionary<string, TrustedAgentKeyOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["AGENT-UNIT-01"] = new TrustedAgentKeyOptions
                {
                    KeyId = "key-unit-01",
                    PublicKeyPath = agentPub,
                    Enabled = true
                }
            }
        });

        var env = new TestHostEnvironment(_tempDir);
        var keyStore = new AgentKeyRegistryStore(options, env, NullLogger<AgentKeyRegistryStore>.Instance);
        _envelopeService = new RsaHybridEnvelopeService(options, keyStore, env, NullLogger<RsaHybridEnvelopeService>.Instance);
    }

    [Fact]
    public async Task EcdheHandshake_And_SessionAesGcmZlib_RoundTrip_Succeeds()
    {
        using var client = EstablishClientSession(out var serverSession, out var helloFrame, out _);

        var hb = new AgentHeartbeatDto
        {
            AgentId = "AGENT-UNIT-01",
            SessionId = serverSession.SessionId,
            MessageId = Guid.NewGuid().ToString(),
            TimestampUtc = DateTimeOffset.UtcNow,
            IntervalSeconds = 5,
            UptimeSeconds = 120
        };

        string uplinkFrame = client.SealUplink("HEARTBEAT", Encoding.UTF8.GetBytes(JsonSerializer.Serialize(hb)), "none");
        var res = _envelopeService.OpenSessionFrame(serverSession, uplinkFrame);
        Assert.Equal("HEARTBEAT", res.MessageType);
        Assert.Equal("AGENT-UNIT-01", res.AgentId);

        var cmd = new AgentCommandDto
        {
            CommandId = Guid.NewGuid().ToString(),
            AgentId = "AGENT-UNIT-01",
            CommandType = "PING_AGENT",
            IssuedAtUtc = DateTimeOffset.UtcNow
        };
        string cmdFrame = _envelopeService.SealSessionCommand(serverSession, cmd);
        byte[] cmdPlain = client.OpenDownlink(cmdFrame);
        var decodedCmd = JsonSerializer.Deserialize<AgentCommandDto>(cmdPlain, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(decodedCmd);
        Assert.Equal("PING_AGENT", decodedCmd!.CommandType);
    }

    [Fact]
    public async Task MitmTamperedEcdhePublicKey_IsRejectedByRsaPss()
    {
        using var clientEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string sessionId = Guid.NewGuid().ToString();
        string clientNonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        string ts = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
        string clientPubB64 = Convert.ToBase64String(clientEcdh.PublicKey.ExportSubjectPublicKeyInfo());

        var body = new SortedDictionary<string, object>(StringComparer.Ordinal)
        {
            ["agentId"] = "AGENT-UNIT-01",
            ["clientEcdhePub"] = clientPubB64,
            ["clientNonce"] = clientNonce,
            ["keyId"] = "key-unit-01",
            ["sessionId"] = sessionId,
            ["timestampUtc"] = ts,
            ["type"] = "HELLO",
            ["v"] = 2
        };
        byte[] canonical = JsonSerializer.SerializeToUtf8Bytes(body, _canonicalJson);
        byte[] sig = _agentRsa.SignData(canonical, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        using var rogueEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        body["clientEcdhePub"] = Convert.ToBase64String(rogueEcdh.PublicKey.ExportSubjectPublicKeyInfo());
        body["signature"] = Convert.ToBase64String(sig);
        string tamperedHello = JsonSerializer.Serialize(body, _canonicalJson);

        await Assert.ThrowsAsync<CryptographicException>(() =>
            _envelopeService.ProcessHelloHandshakeAsync(tamperedHello, null, CancellationToken.None));
    }

    [Fact]
    public void ReplaySeq_And_AadTampering_AreRejected()
    {
        using var client = EstablishClientSession(out var serverSession, out _, out _);
        var hb = new AgentHeartbeatDto
        {
            AgentId = "AGENT-UNIT-01",
            SessionId = serverSession.SessionId,
            MessageId = Guid.NewGuid().ToString(),
            TimestampUtc = DateTimeOffset.UtcNow,
            IntervalSeconds = 5,
            UptimeSeconds = 10
        };
        string frame1 = client.SealUplink("HEARTBEAT", Encoding.UTF8.GetBytes(JsonSerializer.Serialize(hb)), "none");
        _envelopeService.OpenSessionFrame(serverSession, frame1);

        // Replay seq=1
        Assert.Throws<CryptographicException>(() => _envelopeService.OpenSessionFrame(serverSession, frame1));

        // Tamper comp in AAD on seq=2
        string frame2 = client.SealUplink("HEARTBEAT", Encoding.UTF8.GetBytes(JsonSerializer.Serialize(hb)), "none");
        var dict = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(frame2)!;
        var mutated = new Dictionary<string, object>
        {
            ["v"] = 2,
            ["type"] = dict["type"].GetString()!,
            ["agentId"] = dict["agentId"].GetString()!,
            ["sessionId"] = dict["sessionId"].GetString()!,
            ["seq"] = dict["seq"].GetUInt64(),
            ["comp"] = "zlib",
            ["ts"] = dict["ts"].GetString()!,
            ["ct"] = dict["ct"].GetString()!,
            ["tag"] = dict["tag"].GetString()!
        };
        string tamperedFrame = JsonSerializer.Serialize(mutated, _canonicalJson);
        Assert.ThrowsAny<CryptographicException>(() => _envelopeService.OpenSessionFrame(serverSession, tamperedFrame));
    }

    [Fact]
    public void ZipBombOver4MiB_IsRejected()
    {
        using var client = EstablishClientSession(out var serverSession, out _, out _);
        byte[] huge = new byte[5 * 1024 * 1024];
        using var ms = new MemoryStream();
        using (var z = new ZLibStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            z.Write(huge, 0, huge.Length);

        string bombFrame = client.SealUplink("HEARTBEAT", ms.ToArray(), "zlib");
        var ex = Assert.Throws<InvalidDataException>(() => _envelopeService.OpenSessionFrame(serverSession, bombFrame));
        Assert.Contains("zip bomb", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RotateSession_GeneratesNewSession_And_RemoveAgentState_ClearsRam()
    {
        using var client1 = EstablishClientSession(out var serverSession1, out _, out _);
        using var client2 = EstablishClientSession(out var serverSession2, out _, out _);
        Assert.NotEqual(serverSession1.SessionId, serverSession2.SessionId);

        // Frame from session1 must be rejected on session2
        var hb = new AgentHeartbeatDto
        {
            AgentId = "AGENT-UNIT-01",
            SessionId = serverSession1.SessionId,
            MessageId = Guid.NewGuid().ToString(),
            TimestampUtc = DateTimeOffset.UtcNow,
            IntervalSeconds = 5,
            UptimeSeconds = 10
        };
        string oldFrame = client1.SealUplink("HEARTBEAT", Encoding.UTF8.GetBytes(JsonSerializer.Serialize(hb)), "none");
        Assert.Throws<CryptographicException>(() => _envelopeService.OpenSessionFrame(serverSession2, oldFrame));

        // AgentStatusService RemoveAgentState clears RAM state
        var statusService = new AgentStatusService();
        var metric = new AgentMetricDto
        {
            AgentId = "AGENT-UNIT-01",
            SessionId = "sess-a",
            Sequence = 5,
            MessageId = "msg-5"
        };
        Assert.True(statusService.TryValidateMessage(metric, "sess-a", 4, true, out _));
        statusService.RemoveAgentState("AGENT-UNIT-01");
        Assert.True(statusService.TryValidateMessage(
            new AgentMetricDto { AgentId = "AGENT-UNIT-01", SessionId = "sess-b", Sequence = 1, MessageId = "msg-1" },
            null, 0, false, out _));
    }

    [Theory]
    [InlineData("=CMD|'/C calc'!A0", "\"'=CMD|'/C calc'!A0\"")]
    [InlineData("+1+1", "\"'+1+1\"")]
    [InlineData("-2+3", "\"'-2+3\"")]
    [InlineData("@SUM(1,1)", "\"'@SUM(1,1)\"")]
    [InlineData("  =HYPERLINK(\"http://evil\")", "\"'  =HYPERLINK(\"\"http://evil\"\")\"")]
    [InlineData("normal-host", "\"normal-host\"")]
    public void CsvEscape_NeutralizesFormulaInjection(string input, string expected)
    {
        Assert.Equal(expected, CsvSanitizer.EscapeCell(input));
    }

    [Fact]
    public void TcpIpSecurityTracker_BlocksIpAfterMoreThan5Failures()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var tracker = new TcpIpSecurityTracker(
            maxFailuresPerWindow: 5,
            window: TimeSpan.FromMinutes(1),
            blockDuration: TimeSpan.FromMinutes(3),
            utcNow: () => now);

        for (int i = 0; i < 5; i++)
        {
            Assert.False(tracker.RecordFailure("10.0.0.99", out _));
            Assert.False(tracker.IsBlocked("10.0.0.99", out _));
        }

        // 6th failure within 1 minute triggers 3-minute block
        Assert.True(tracker.RecordFailure("10.0.0.99", out var blockedUntil));
        Assert.True(tracker.IsBlocked("10.0.0.99", out _));
        Assert.True(blockedUntil > now);

        now = now.AddMinutes(4);
        Assert.False(tracker.IsBlocked("10.0.0.99", out _));
    }

    private ClientSessionHelper EstablishClientSession(
        out AgentSessionCryptoContext serverSession,
        out string helloFrame,
        out string helloAckFrame)
    {
        using var clientEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string sessionId = Guid.NewGuid().ToString();
        byte[] clientNonce = RandomNumberGenerator.GetBytes(16);
        string ts = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");

        var helloBody = new SortedDictionary<string, object>(StringComparer.Ordinal)
        {
            ["agentId"] = "AGENT-UNIT-01",
            ["clientEcdhePub"] = Convert.ToBase64String(clientEcdh.PublicKey.ExportSubjectPublicKeyInfo()),
            ["clientNonce"] = Convert.ToBase64String(clientNonce),
            ["keyId"] = "key-unit-01",
            ["sessionId"] = sessionId,
            ["timestampUtc"] = ts,
            ["type"] = "HELLO",
            ["v"] = 2
        };
        byte[] canonicalHello = JsonSerializer.SerializeToUtf8Bytes(helloBody, _canonicalJson);
        byte[] sig = _agentRsa.SignData(canonicalHello, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        helloBody["signature"] = Convert.ToBase64String(sig);
        helloFrame = JsonSerializer.Serialize(helloBody, _canonicalJson);

        var res = _envelopeService.ProcessHelloHandshakeAsync(helloFrame, null, CancellationToken.None).GetAwaiter().GetResult();
        serverSession = res.SessionContext;
        helloAckFrame = res.HelloAckFrame;

        using var ackDoc = JsonDocument.Parse(helloAckFrame);
        JsonElement ackRoot = ackDoc.RootElement;
        var ackBody = new SortedDictionary<string, object>(StringComparer.Ordinal)
        {
            ["agentId"] = ackRoot.GetProperty("agentId").GetString()!,
            ["serverEcdhePub"] = ackRoot.GetProperty("serverEcdhePub").GetString()!,
            ["serverNonce"] = ackRoot.GetProperty("serverNonce").GetString()!,
            ["sessionId"] = ackRoot.GetProperty("sessionId").GetString()!,
            ["timestampUtc"] = ackRoot.GetProperty("timestampUtc").GetString()!,
            ["ttlSeconds"] = ackRoot.GetProperty("ttlSeconds").GetInt32(),
            ["type"] = "HELLO_ACK",
            ["v"] = 2
        };
        byte[] canonicalAck = JsonSerializer.SerializeToUtf8Bytes(ackBody, _canonicalJson);
        byte[] transcriptInput = new byte[canonicalHello.Length + canonicalAck.Length];
        Buffer.BlockCopy(canonicalHello, 0, transcriptInput, 0, canonicalHello.Length);
        Buffer.BlockCopy(canonicalAck, 0, transcriptInput, canonicalHello.Length, canonicalAck.Length);
        byte[] transcriptHash = SHA256.HashData(transcriptInput);

        using var serverPubEcdh = ECDiffieHellman.Create();
        serverPubEcdh.ImportSubjectPublicKeyInfo(Convert.FromBase64String(ackRoot.GetProperty("serverEcdhePub").GetString()!), out _);
        byte[] z = clientEcdh.DeriveRawSecretAgreement(serverPubEcdh.PublicKey);
        byte[] serverNonce = Convert.FromBase64String(ackRoot.GetProperty("serverNonce").GetString()!);
        byte[] salt = new byte[clientNonce.Length + serverNonce.Length];
        Buffer.BlockCopy(clientNonce, 0, salt, 0, clientNonce.Length);
        Buffer.BlockCopy(serverNonce, 0, salt, clientNonce.Length, serverNonce.Length);

        byte[] infoPrefix = Encoding.UTF8.GetBytes($"Nhóm 1 - Đề tài 1-Session-v2|AGENT-UNIT-01|{sessionId}");
        byte[] info = new byte[infoPrefix.Length + transcriptHash.Length];
        Buffer.BlockCopy(infoPrefix, 0, info, 0, infoPrefix.Length);
        Buffer.BlockCopy(transcriptHash, 0, info, infoPrefix.Length, transcriptHash.Length);

        byte[] master = HKDF.DeriveKey(HashAlgorithmName.SHA256, z, 72, salt, info);
        return new ClientSessionHelper("AGENT-UNIT-01", sessionId, master);
    }

    public void Dispose()
    {
        _envelopeService.Dispose();
        _serverRsa.Dispose();
        _agentRsa.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private sealed class ClientSessionHelper : IDisposable
    {
        private readonly string _agentId;
        private readonly string _sessionId;
        private readonly byte[] _kA2S;
        private readonly byte[] _kS2A;
        private readonly byte[] _saltA2S;
        private readonly byte[] _saltS2A;
        private ulong _sendSeq;

        public ClientSessionHelper(string agentId, string sessionId, byte[] master)
        {
            _agentId = agentId;
            _sessionId = sessionId;
            _kA2S = master[..32];
            _kS2A = master[32..64];
            _saltA2S = master[64..68];
            _saltS2A = master[68..72];
        }

        public string SealUplink(string type, byte[] payload, string comp)
        {
            _sendSeq++;
            string ts = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
            byte[] nonce = new byte[12];
            Buffer.BlockCopy(_saltA2S, 0, nonce, 0, 4);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4, 8), _sendSeq);
            byte[] aad = AgentSessionCryptoContext.BuildAad("A2S", type, _agentId, _sessionId, _sendSeq, comp, ts);
            byte[] ct = new byte[payload.Length];
            byte[] tag = new byte[16];
            using var aes = new AesGcm(_kA2S, 16);
            aes.Encrypt(nonce, payload, ct, tag, aad);
            return JsonSerializer.Serialize(new
            {
                v = 2, type, agentId = _agentId, sessionId = _sessionId, seq = _sendSeq, comp, ts,
                ct = Convert.ToBase64String(ct), tag = Convert.ToBase64String(tag)
            });
        }

        public byte[] OpenDownlink(string frame)
        {
            using var doc = JsonDocument.Parse(frame);
            var r = doc.RootElement;
            ulong seq = r.GetProperty("seq").GetUInt64();
            string type = r.GetProperty("type").GetString()!;
            string comp = r.GetProperty("comp").GetString()!;
            string ts = r.GetProperty("ts").GetString()!;
            byte[] ct = Convert.FromBase64String(r.GetProperty("ct").GetString()!);
            byte[] tag = Convert.FromBase64String(r.GetProperty("tag").GetString()!);
            byte[] nonce = new byte[12];
            Buffer.BlockCopy(_saltS2A, 0, nonce, 0, 4);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4, 8), seq);
            byte[] aad = AgentSessionCryptoContext.BuildAad("S2A", type, _agentId, _sessionId, seq, comp, ts);
            byte[] pt = new byte[ct.Length];
            using var aes = new AesGcm(_kS2A, 16);
            aes.Decrypt(nonce, ct, tag, pt, aad);
            return pt;
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_kA2S);
            CryptographicOperations.ZeroMemory(_kS2A);
        }
    }

    private sealed class TestHostEnvironment : IHostEnvironment
    {
        public TestHostEnvironment(string root) => ContentRootPath = root;
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "Monitoring.Tests";
        public string ContentRootPath { get; set; }
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
