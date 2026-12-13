
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Logging;

namespace Monitoring.Server.Hubs;

[Authorize]
public sealed class MonitoringHub : Hub
{
    private readonly ILogger<MonitoringHub> _logger;

    public MonitoringHub(ILogger<MonitoringHub> logger)
    {
        _logger = logger;
    }

    // ==========================================
    // CLIENT CONNECTED
    // ==========================================

    public override async Task OnConnectedAsync()
    {
        _logger.LogInformation(
            "Dashboard connected to MonitoringHub. ConnectionId: {ConnectionId}",
            Context.ConnectionId);

        await base.OnConnectedAsync();
    }

    // ==========================================
    // CLIENT DISCONNECTED
    // ==========================================

    public override async Task OnDisconnectedAsync(
        Exception? exception)
    {
        if (exception != null)
        {
            _logger.LogWarning(
                exception,
                "Dashboard disconnected unexpectedly. ConnectionId: {ConnectionId}",
                Context.ConnectionId);
        }
        else
        {
            _logger.LogInformation(
                "Dashboard disconnected. ConnectionId: {ConnectionId}",
                Context.ConnectionId);
        }

        await base.OnDisconnectedAsync(exception);
    }

    // ==========================================
    // CONNECTION TEST
    // ==========================================

    public DateTimeOffset Ping()
    {
        return DateTimeOffset.UtcNow;
    }
}
