using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Logging;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Services;

public sealed class ActiveAgentConnection : IDisposable
{
    public string AgentId { get; }
    public string RemoteIp { get; }
    public DateTimeOffset ConnectedAtUtc { get; } = DateTimeOffset.UtcNow;

    private readonly Stream _stream;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly object _sessionLock = new();
    private AgentSessionCryptoContext? _session;
    private bool _disposed;

    public ActiveAgentConnection(string agentId, Stream stream, string remoteIp)
    {
        AgentId = agentId;
        _stream = stream;
        RemoteIp = remoteIp;
    }

    public AgentSessionCryptoContext? GetSession()
    {
        lock (_sessionLock)
        {
            return _session;
        }
    }

    public bool SetSession(AgentSessionCryptoContext newSession)
    {
        AgentSessionCryptoContext? oldSession;
        lock (_sessionLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            oldSession = _session;
            _session = newSession;
        }

        oldSession?.Dispose();
        return oldSession != null;
    }

    public async Task WriteFrameAsync(string asciiFrame, CancellationToken cancellationToken)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(asciiFrame);
        await _writeLock.WaitAsync(cancellationToken);
        try
        {
            await _stream.WriteAsync(bytes.AsMemory(), cancellationToken);
            await _stream.FlushAsync(cancellationToken);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public void ForceClose()
    {
        try
        {
            _stream.Close();
        }
        catch
        {
            // Bỏ qua lỗi nếu stream đã đóng từ trước.
        }
    }

    public void Dispose()
    {
        AgentSessionCryptoContext? sessionToDispose;
        lock (_sessionLock)
        {
            if (_disposed)
                return;
            _disposed = true;
            sessionToDispose = _session;
            _session = null;
        }

        sessionToDispose?.Dispose();
        _writeLock.Dispose();
    }
}

public sealed class CommandDispatchResult
{
    public bool Connected { get; init; }
    public bool AckReceived { get; init; }
    public AgentCommandAckDto? Ack { get; init; }
    public string? ErrorMessage { get; init; }
}

/// <summary>
/// Quản lý các kết nối TCP 2 chiều đang mở của từng Agent và điều phối gửi lệnh
/// mã hóa RSA Hybrid (Server -> Agent) kèm chờ phản hồi COMMAND_ACK.
/// </summary>
public sealed class AgentConnectionRegistry
{
    private readonly RsaHybridEnvelopeService _envelopeService;
    private readonly ILogger<AgentConnectionRegistry> _logger;

    private readonly ConcurrentDictionary<string, ActiveAgentConnection> _connections =
        new(StringComparer.Ordinal);

    private readonly ConcurrentDictionary<string, TaskCompletionSource<AgentCommandAckDto>> _pendingAcks =
        new(StringComparer.Ordinal);

    public AgentConnectionRegistry(
        RsaHybridEnvelopeService envelopeService,
        ILogger<AgentConnectionRegistry> logger)
    {
        _envelopeService = envelopeService;
        _logger = logger;
    }

    public ActiveAgentConnection RegisterConnection(string agentId, Stream stream, string remoteIp)
    {
        var connection = new ActiveAgentConnection(agentId, stream, remoteIp);
        _connections[agentId] = connection;
        _logger.LogInformation(
            "Registered active bidirectional TCP channel for Agent {AgentId} ({RemoteIp}).",
            agentId, remoteIp);
        return connection;
    }

    public void UnregisterConnection(string agentId, ActiveAgentConnection connection)
    {
        if (_connections.TryGetValue(agentId, out var current) && ReferenceEquals(current, connection))
        {
            _connections.TryRemove(agentId, out _);
            _logger.LogInformation("Unregistered active TCP channel for Agent {AgentId}.", agentId);
        }

        connection.Dispose();
    }

    public bool DisconnectAgent(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId))
            return false;

        if (_connections.TryRemove(agentId, out var connection))
        {
            connection.ForceClose();
            connection.Dispose();
            _logger.LogWarning("Force-disconnected active TCP session for Agent {AgentId}.", agentId);
            return true;
        }

        return false;
    }

    public bool IsConnected(string agentId) =>
        !string.IsNullOrWhiteSpace(agentId) && _connections.ContainsKey(agentId);

    public IReadOnlyList<string> GetConnectedAgentIds() =>
        _connections.Keys.OrderBy(x => x, StringComparer.Ordinal).ToArray();

    public async Task<CommandDispatchResult> SendEncryptedCommandAsync(
        AgentCommandDto command,
        TimeSpan ackTimeout,
        CancellationToken cancellationToken)
    {
        if (!_connections.TryGetValue(command.AgentId, out var connection))
        {
            return new CommandDispatchResult
            {
                Connected = false,
                ErrorMessage = $"Agent '{command.AgentId}' does not have an active TCP connection."
            };
        }

        AgentSessionCryptoContext? session = connection.GetSession();
        string encryptedFrame = session != null
            ? _envelopeService.SealSessionCommand(session, command)
            : await _envelopeService.SealServerCommandAsync(command, cancellationToken);

        var ackTcs = new TaskCompletionSource<AgentCommandAckDto>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _pendingAcks[command.CommandId] = ackTcs;

        try
        {
            await connection.WriteFrameAsync(encryptedFrame, cancellationToken);

            _logger.LogInformation(
                "Sent RSA-encrypted command {CommandType} ({CommandId}) to Agent {AgentId}.",
                command.CommandType, command.CommandId, command.AgentId);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(ackTimeout);

            using (timeoutCts.Token.Register(() => ackTcs.TrySetCanceled(timeoutCts.Token)))
            {
                try
                {
                    AgentCommandAckDto ack = await ackTcs.Task;
                    return new CommandDispatchResult
                    {
                        Connected = true,
                        AckReceived = true,
                        Ack = ack
                    };
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    return new CommandDispatchResult
                    {
                        Connected = true,
                        AckReceived = false,
                        Ack = new AgentCommandAckDto
                        {
                            CommandId = command.CommandId,
                            AgentId = command.AgentId,
                            CommandType = command.CommandType,
                            Status = "DISPATCHED",
                            Message = "Encrypted command sent to Agent; waiting for ACK.",
                            ExecutedAtUtc = DateTimeOffset.UtcNow
                        }
                    };
                }
            }
        }
        finally
        {
            _pendingAcks.TryRemove(command.CommandId, out _);
        }
    }

    public bool CompleteCommandAck(AgentCommandAckDto ack)
    {
        if (_pendingAcks.TryRemove(ack.CommandId, out var tcs))
        {
            return tcs.TrySetResult(ack);
        }

        return false;
    }
}
