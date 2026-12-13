using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Monitoring.Server.Notifications;

namespace Monitoring.Server.Workers;

public sealed class AlertWebhookWorker : BackgroundService
{
    private readonly AlertWebhookQueue _queue;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<AlertWebhookWorker> _logger;

    public AlertWebhookWorker(
        AlertWebhookQueue queue,
        IServiceScopeFactory scopeFactory,
        ILogger<AlertWebhookWorker> logger)
    {
        _queue = queue;
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var alert in _queue.ReadAllAsync(stoppingToken))
        {
            try
            {
                await using var scope = _scopeFactory.CreateAsyncScope();
                var notifier = scope.ServiceProvider.GetRequiredService<AlertWebhookNotifier>();
                await notifier.SendAsync(alert, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "AlertWebhookWorker failed to send webhook for Alert {AlertId}.", alert.Id);
            }
        }
    }
}
