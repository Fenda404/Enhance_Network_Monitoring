using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Monitoring.Server.Configuration;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Services;

public sealed class TcpClientHandler
{
    private const int ReadBufferSize = 8192;

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly RsaHybridEnvelopeService _envelopeService;
    private readonly AgentConnectionRegistry _connectionRegistry;
    private readonly MonitoringNotificationService _notificationService;
    private readonly TcpIpSecurityTracker _ipSecurityTracker;
    private readonly TcpServerOptions _options;
    private readonly ILogger<TcpClientHandler> _logger;

    private readonly SemaphoreSlim _messageSemaphore;

    public TcpClientHandler(
        IServiceScopeFactory scopeFactory,
        RsaHybridEnvelopeService envelopeService,
        AgentConnectionRegistry connectionRegistry,
        MonitoringNotificationService notificationService,
        TcpIpSecurityTracker ipSecurityTracker,
        IOptions<TcpServerOptions> options,
        ILogger<TcpClientHandler> logger)
    {
        _scopeFactory = scopeFactory;
        _envelopeService = envelopeService;
        _connectionRegistry = connectionRegistry;
        _notificationService = notificationService;
        _ipSecurityTracker = ipSecurityTracker;
        _options = options.Value;
        _logger = logger;

        if (_options.MaxConcurrentMessages < 1)
            throw new InvalidOperationException("TcpServer:MaxConcurrentMessages must be greater than zero.");
        if (_options.ClientTimeoutSeconds < 1)
            throw new InvalidOperationException("TcpServer:ClientTimeoutSeconds must be greater than zero.");
        if (_options.MaxFrameDurationSeconds < 1)
            throw new InvalidOperationException("TcpServer:MaxFrameDurationSeconds must be greater than zero.");
        if (_options.MaxFrameBytes is < 1024 or > 10_485_760)
            throw new InvalidOperationException("TcpServer:MaxFrameBytes must be between 1 KiB and 10 MiB.");

        _messageSemaphore = new SemaphoreSlim(
            _options.MaxConcurrentMessages,
            _options.MaxConcurrentMessages);
    }

    public async Task HandleAsync(
        TcpClient client,
        X509Certificate2? serverCertificate,
        CancellationToken cancellationToken)
    {
        client.NoDelay = true;

        var remoteEndPoint = client.Client.RemoteEndPoint as IPEndPoint;
        string remoteIp = remoteEndPoint?.Address.ToString() ?? "Unknown";
        string remoteEndpoint = remoteEndPoint?.ToString() ?? "Unknown";

        Stream transportStream = client.GetStream();
        SslStream? sslStream = null;

        ActiveAgentConnection? registeredConnection = null;
        string? authenticatedAgentId = null;

        _logger.LogInformation(
            "Agent TCP connection accepted. IP: {RemoteIp}, Endpoint: {RemoteEndpoint}, TLS: {UseTls}.",
            remoteIp, remoteEndpoint, _options.UseTls);

        try
        {
            if (_options.UseTls)
            {
                sslStream = new SslStream(transportStream, leaveInnerStreamOpen: false);
                await sslStream.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCertificate,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                    },
                    cancellationToken);

                transportStream = sslStream;
            }

            using var frameBuffer = new MemoryStream();
            byte[] readBuffer = new byte[ReadBufferSize];
            long frameStartedTimestamp = 0;

            TimeSpan clientTimeout = TimeSpan.FromSeconds(_options.ClientTimeoutSeconds);
            TimeSpan frameTimeout = TimeSpan.FromSeconds(_options.MaxFrameDurationSeconds);

            bool shouldCloseConnection = false;

            while (!cancellationToken.IsCancellationRequested && !shouldCloseConnection)
            {
                int bytesRead;
                TimeSpan currentReadTimeout = clientTimeout;
                bool frameDeadlineLimitsRead = false;

                if (frameBuffer.Length > 0)
                {
                    TimeSpan elapsed = Stopwatch.GetElapsedTime(frameStartedTimestamp);
                    TimeSpan remaining = frameTimeout - elapsed;

                    if (remaining <= TimeSpan.Zero)
                        throw new TimeoutException("TCP frame exceeded the maximum completion time.");

                    if (remaining <= clientTimeout)
                    {
                        currentReadTimeout = remaining;
                        frameDeadlineLimitsRead = true;
                    }
                }

                using (var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    timeoutCts.CancelAfter(currentReadTimeout);
                    try
                    {
                        bytesRead = await transportStream.ReadAsync(
                            readBuffer.AsMemory(),
                            timeoutCts.Token);
                    }
                    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                    {
                        if (frameDeadlineLimitsRead)
                            throw new TimeoutException("TCP frame exceeded the maximum completion time.");

                        throw new TimeoutException("Agent did not send data within the allowed time.");
                    }
                }

                if (bytesRead == 0)
                {
                    if (frameBuffer.Length > 0)
                        throw new InvalidDataException("TCP connection closed before the message terminator.");

                    break;
                }

                for (int i = 0; i < bytesRead; i++)
                {
                    byte currentByte = readBuffer[i];

                    if (currentByte == (byte)'\n')
                    {
                        int frameLength = (int)frameBuffer.Length;
                        if (frameLength > 0 && frameBuffer.GetBuffer()[frameLength - 1] == (byte)'\r')
                        {
                            frameBuffer.SetLength(frameLength - 1);
                            frameLength--;
                        }

                        if (frameLength == 0)
                        {
                            frameBuffer.SetLength(0);
                            frameStartedTimestamp = 0;
                            continue;
                        }

                        string frame = Encoding.ASCII.GetString(frameBuffer.GetBuffer(), 0, frameLength);
                        frameBuffer.SetLength(0);
                        frameStartedTimestamp = 0;

                        (string? verifiedAgentId, AgentEnrollmentAckDto? enrollmentAck, string? replyPublicKeyPem, ActiveAgentConnection? helloConnection) =
                            await ProcessFrameAsync(
                                frame,
                                authenticatedAgentId,
                                registeredConnection,
                                transportStream,
                                remoteIp,
                                remoteEndpoint,
                                cancellationToken);

                        if (helloConnection != null && registeredConnection == null)
                        {
                            authenticatedAgentId = verifiedAgentId;
                            registeredConnection = helloConnection;
                        }

                        if (enrollmentAck != null &&
                            string.Equals(enrollmentAck.Status, "REJECTED", StringComparison.OrdinalIgnoreCase))
                        {
                            string rejectFrame = await _envelopeService.SealServerEnrollmentAckAsync(
                                enrollmentAck,
                                cancellationToken,
                                overrideAgentPublicKeyPem: replyPublicKeyPem);

                            byte[] rejectBytes = Encoding.ASCII.GetBytes(rejectFrame);
                            await transportStream.WriteAsync(rejectBytes.AsMemory(), cancellationToken);
                            await transportStream.FlushAsync(cancellationToken);

                            _logger.LogWarning(
                                "Sent encrypted REGISTER_ACK (REJECTED) to Agent {AgentId} and closing connection.",
                                enrollmentAck.AgentId);

                            shouldCloseConnection = true;
                            break;
                        }

                        if (!string.IsNullOrWhiteSpace(verifiedAgentId) && registeredConnection == null)
                        {
                            authenticatedAgentId = verifiedAgentId;
                            registeredConnection = _connectionRegistry.RegisterConnection(
                                verifiedAgentId,
                                transportStream,
                                remoteIp);
                        }

                        if (registeredConnection == null && !string.IsNullOrWhiteSpace(authenticatedAgentId))
                        {
                            // Already registered inside ProcessFrameAsync during HELLO
                        }

                        if (enrollmentAck != null && registeredConnection != null)
                        {
                            string ackFrame = await _envelopeService.SealServerEnrollmentAckAsync(
                                enrollmentAck,
                                cancellationToken);

                            await registeredConnection.WriteFrameAsync(ackFrame, cancellationToken);

                            _logger.LogInformation(
                                "Sent encrypted REGISTER_ACK ({Status}) to Agent {AgentId}.",
                                enrollmentAck.Status, enrollmentAck.AgentId);
                        }
                    }
                    else
                    {
                        if (currentByte > 0x7F)
                            throw new InvalidDataException("TCP frame contains non-ASCII characters.");

                        if (frameBuffer.Length == 0)
                            frameStartedTimestamp = Stopwatch.GetTimestamp();

                        if (frameBuffer.Length >= _options.MaxFrameBytes)
                            throw new InvalidDataException("TCP frame exceeds MaxFrameBytes.");

                        frameBuffer.WriteByte(currentByte);
                    }
                }
            }
        }
        finally
        {
            if (authenticatedAgentId != null && registeredConnection != null)
            {
                _connectionRegistry.UnregisterConnection(authenticatedAgentId, registeredConnection);
            }

            if (sslStream != null)
            {
                await sslStream.DisposeAsync();
            }

            _logger.LogInformation(
                "Agent TCP connection closed. Agent: {AgentId}, IP: {RemoteIp}, Endpoint: {RemoteEndpoint}.",
                authenticatedAgentId ?? "Unauthenticated", remoteIp, remoteEndpoint);
        }
    }

    private async Task<(string? VerifiedAgentId, AgentEnrollmentAckDto? EnrollmentAck, string? ReplyPublicKeyPem, ActiveAgentConnection? HelloConnection)> ProcessFrameAsync(
        string frame,
        string? boundAgentId,
        ActiveAgentConnection? existingConnection,
        Stream transportStream,
        string remoteIp,
        string remoteEndpoint,
        CancellationToken cancellationToken)
    {
        await _messageSemaphore.WaitAsync(cancellationToken);

        try
        {
            await using var scope = _scopeFactory.CreateAsyncScope();

            try
            {
                if (IsProtocolV2Frame(frame, out string? v2Type))
                {
                    if (string.Equals(v2Type, "HELLO", StringComparison.Ordinal))
                    {
                        var (sessionCtx, helloAckFrame, agentId, _, sessionId) =
                            await _envelopeService.ProcessHelloHandshakeAsync(
                                frame,
                                boundAgentId,
                                cancellationToken);

                        ActiveAgentConnection conn = existingConnection
                            ?? _connectionRegistry.RegisterConnection(agentId, transportStream, remoteIp);

                        bool wasRotation = conn.SetSession(sessionCtx);
                        await conn.WriteFrameAsync(helloAckFrame, cancellationToken);

                        _logger.LogInformation(
                            "ECDHE-P256 + HKDF-SHA256 + AES-256-GCM {Mode} completed for Agent {AgentId} (SessionId={SessionId}).",
                            wasRotation ? "session rotation" : "handshake",
                            agentId,
                            sessionId);

                        _ipSecurityTracker.RecordSuccess(remoteIp);

                        if (wasRotation)
                        {
                            var auditLog = scope.ServiceProvider.GetRequiredService<AuditLogService>();
                            await auditLog.RecordAsync(
                                actor: $"agent:{agentId}",
                                action: "AgentSessionRotated",
                                entityType: "AgentSession",
                                entityId: sessionId,
                                details: $"Rotated ECDHE-P256 AES-256-GCM session from {remoteIp}.",
                                cancellationToken: cancellationToken);
                        }

                        return (agentId, null, null, conn);
                    }

                    AgentSessionCryptoContext? activeSession = existingConnection?.GetSession();
                    if (activeSession == null)
                        throw new CryptographicException("Received v2 session data frame before ECDHE HELLO handshake.");

                    AgentEnvelopeResult v2Envelope = _envelopeService.OpenSessionFrame(activeSession, frame);
                    var v2Result = await DispatchOpenedEnvelopeAsync(
                        v2Envelope,
                        boundAgentId,
                        scope.ServiceProvider,
                        remoteIp,
                        cancellationToken);
                    return (v2Result.VerifiedAgentId, v2Result.EnrollmentAck, v2Result.ReplyPublicKeyPem, null);
                }

                AgentEnvelopeResult envelope = await _envelopeService.OpenAgentEnvelopeAsync(
                    frame,
                    cancellationToken);

                var v1Result = await DispatchOpenedEnvelopeAsync(
                    envelope,
                    boundAgentId,
                    scope.ServiceProvider,
                    remoteIp,
                    cancellationToken);
                return (v1Result.VerifiedAgentId, v1Result.EnrollmentAck, v1Result.ReplyPublicKeyPem, null);
            }
            catch (Exception ex) when (
                ex is CryptographicException ||
                ex is InvalidDataException ||
                ex is JsonException ||
                ex is FormatException ||
                ex is KeyNotFoundException)
            {
                _logger.LogWarning(
                    ex,
                    "SECURITY: Rejected Agent frame ({ErrorType}). Remote IP: {RemoteIp}, Endpoint: {RemoteEndpoint}.",
                    ex.GetType().Name, remoteIp, remoteEndpoint);

                await TryCreateSecurityAlertAsync(
                    scope.ServiceProvider,
                    remoteIp,
                    $"TCP session/envelope validation failed ({ex.GetType().Name}): {ex.Message}",
                    cancellationToken,
                    agentId: boundAgentId);

                if (_ipSecurityTracker.RecordFailure(remoteIp, out DateTimeOffset blockedUntilUtc))
                {
                    _logger.LogWarning(
                        "SECURITY: Temporarily blocked TCP IP {RemoteIp} until {BlockedUntilUtc:O} due to repeated auth/frame failures.",
                        remoteIp, blockedUntilUtc);

                    var auditLog = scope.ServiceProvider.GetRequiredService<AuditLogService>();
                    await auditLog.RecordAsync(
                        actor: $"ip:{remoteIp}",
                        action: "TcpIpTemporarilyBlocked",
                        entityType: "TcpSecurity",
                        entityId: remoteIp,
                        details: $"Blocked for 3 minutes until {blockedUntilUtc:O} after repeated invalid/malformed frames.",
                        cancellationToken: cancellationToken);
                }

                throw;
            }
        }
        finally
        {
            _messageSemaphore.Release();
        }
    }

    private static bool IsProtocolV2Frame(string frame, out string? messageType)
    {
        messageType = null;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(frame);
            if (doc.RootElement.TryGetProperty("v", out JsonElement vElem) &&
                vElem.ValueKind == JsonValueKind.Number &&
                vElem.GetInt32() == 2)
            {
                if (doc.RootElement.TryGetProperty("type", out JsonElement typeElem))
                    messageType = typeElem.GetString();
                return true;
            }
        }
        catch (JsonException)
        {
        }

        return false;
    }

    private async Task<(string? VerifiedAgentId, AgentEnrollmentAckDto? EnrollmentAck, string? ReplyPublicKeyPem)> DispatchOpenedEnvelopeAsync(
        AgentEnvelopeResult envelope,
        string? boundAgentId,
        IServiceProvider serviceProvider,
        string remoteIp,
        CancellationToken cancellationToken)
    {
        if (boundAgentId != null &&
            !string.Equals(boundAgentId, envelope.AgentId, StringComparison.Ordinal))
        {
            throw new CryptographicException(
                $"Connection bound to Agent '{boundAgentId}' attempted to send data as '{envelope.AgentId}'.");
        }

        if (envelope.MessageType == "REGISTER" && envelope.EnrollmentAck != null)
        {
            AgentEnrollmentAckDto ack = envelope.EnrollmentAck;
            bool isRejected = string.Equals(ack.Status, "REJECTED", StringComparison.OrdinalIgnoreCase);

            var auditLog = serviceProvider.GetRequiredService<AuditLogService>();
            await auditLog.RecordAsync(
                actor: $"agent:{ack.AgentId}",
                action: isRejected ? "AgentEnrollmentRejected" : "AgentEnrolled",
                entityType: "AgentKey",
                entityId: ack.KeyId,
                details: $"Auto-enrollment {ack.Status} from {remoteIp}: {ack.Message}",
                cancellationToken: cancellationToken);

            if (isRejected)
            {
                _logger.LogWarning(
                    "SECURITY: Rejected REGISTER for Agent {AgentId} ({RemoteIp}): {Reason}",
                    ack.AgentId, remoteIp, ack.Message);

                await TryCreateSecurityAlertAsync(
                    serviceProvider,
                    remoteIp,
                    $"Enrollment conflict for Agent '{ack.AgentId}': {ack.Message}",
                    cancellationToken,
                    agentId: ack.AgentId);

                return (null, ack, envelope.ReplyPublicKeyPem);
            }

            return (ack.AgentId, ack, null);
        }

        if (envelope.MessageType == "METRIC" && envelope.Metric != null)
        {
            var monitoringService = serviceProvider.GetRequiredService<MonitoringService>();
            await monitoringService.ProcessMetricAsync(envelope.Metric, remoteIp, cancellationToken);
            return (envelope.AgentId, null, null);
        }

        if (envelope.MessageType == "HEARTBEAT" && envelope.Heartbeat != null)
        {
            var monitoringService = serviceProvider.GetRequiredService<MonitoringService>();
            await monitoringService.ProcessHeartbeatAsync(envelope.Heartbeat, remoteIp, cancellationToken);
            return (envelope.AgentId, null, null);
        }

        if (envelope.MessageType == "COMMAND_ACK" && envelope.CommandAck != null)
        {
            AgentCommandAckDto ack = envelope.CommandAck;
            _connectionRegistry.CompleteCommandAck(ack);

            var auditLog = serviceProvider.GetRequiredService<AuditLogService>();
            await auditLog.RecordAsync(
                actor: $"agent:{ack.AgentId}",
                action: "AgentCommandAck",
                entityType: "AgentCommand",
                entityId: ack.CommandId,
                details: $"{ack.CommandType} => {ack.Status}: {ack.Message}",
                cancellationToken: cancellationToken);

            await _notificationService.PublishCommandAckAsync(ack, cancellationToken);

            _logger.LogInformation(
                "Received encrypted COMMAND_ACK from Agent {AgentId}: {CommandType} => {Status} ({Message}).",
                ack.AgentId, ack.CommandType, ack.Status, ack.Message);

            return (envelope.AgentId, null, null);
        }

        throw new InvalidDataException("Envelope contained no supported payload.");
    }

    private async Task TryCreateSecurityAlertAsync(
        IServiceProvider serviceProvider,
        string remoteIp,
        string reason,
        CancellationToken cancellationToken,
        string? agentId = null)
    {
        try
        {
            var alertService = serviceProvider.GetRequiredService<AlertService>();
            await alertService.CreateSecurityAlertAsync(remoteIp, reason, cancellationToken, agentId);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Failed to record Security Alert for IP {RemoteIp}.",
                remoteIp);
        }
    }
}
