using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Logging;

using Monitoring.Server.Hubs;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Services;

public sealed class MonitoringNotificationService
{
    private readonly IHubContext<MonitoringHub> _hubContext;
    private readonly ILogger<MonitoringNotificationService> _logger;

    public MonitoringNotificationService(
        IHubContext<MonitoringHub> hubContext,
        ILogger<MonitoringNotificationService> logger)
    {
        _hubContext = hubContext;
        _logger = logger;
    }

    public Task PublishMetricUpdatedAsync(
        AgentMetricDto metric,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(metric);
        return SendSafelyAsync("MetricUpdated", metric, cancellationToken);
    }

    public Task PublishAgentStatusChangedAsync(
        AgentStatusDto agentStatus,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(agentStatus);
        return SendSafelyAsync("AgentStatusChanged", agentStatus, cancellationToken);
    }

    public Task PublishAlertUpdatedAsync(
        AlertDto alert,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alert);
        return SendSafelyAsync("AlertUpdated", alert, cancellationToken);
    }

    public Task PublishCommandAckAsync(
        AgentCommandAckDto ack,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ack);
        return SendSafelyAsync("CommandAckReceived", ack, cancellationToken);
    }

    public Task PublishAgentDeletedAsync(
        string agentId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
            return Task.CompletedTask;

        return SendSafelyAsync("AgentDeleted", agentId, cancellationToken);
    }

    private async Task SendSafelyAsync<T>(
        string eventName,
        T payload,
        CancellationToken cancellationToken)
    {
        try
        {
            await _hubContext.Clients.All.SendAsync(eventName, payload, cancellationToken);
            _logger.LogDebug("SignalR event {EventName} broadcast successfully.", eventName);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to broadcast SignalR event {EventName}.", eventName);
        }
    }
}
