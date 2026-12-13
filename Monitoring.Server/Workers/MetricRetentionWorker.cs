using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Monitoring.Server.Configuration;
using Monitoring.Server.Data;

namespace Monitoring.Server.Workers;

public sealed class MetricRetentionWorker : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly MonitoringRetentionOptions _options;
    private readonly ILogger<MetricRetentionWorker> _logger;

    public MetricRetentionWorker(IServiceScopeFactory scopeFactory,
        IOptions<MonitoringRetentionOptions> options,
        ILogger<MetricRetentionWorker> logger)
    {
        _scopeFactory = scopeFactory;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                int days = Math.Clamp(_options.MetricRetentionDays, 1, 3650);
                await using var scope = _scopeFactory.CreateAsyncScope();
                var db = scope.ServiceProvider.GetRequiredService<MonitoringDbContext>();
                DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddDays(-days);
                int deleted = await db.Metrics
                    .Where(x => x.Timestamp < cutoff)
                    .ExecuteDeleteAsync(stoppingToken);
                int auditDays = Math.Clamp(_options.AuditLogRetentionDays, 30, 3650);
                DateTimeOffset auditCutoff = DateTimeOffset.UtcNow.AddDays(-auditDays);
                int deletedAuditRows = await db.AuditLogs
                    .Where(x => x.CreatedAt < auditCutoff)
                    .ExecuteDeleteAsync(stoppingToken);
                if (deleted > 0 || deletedAuditRows > 0)
                    _logger.LogInformation(
                        "Retention removed {MetricCount} metrics older than {MetricDays} days and {AuditCount} audit rows older than {AuditDays} days.",
                        deleted, days, deletedAuditRows, auditDays);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Metric retention cleanup failed.");
            }

            int interval = Math.Clamp(_options.CleanupIntervalHours, 1, 168);
            await Task.Delay(TimeSpan.FromHours(interval), stoppingToken);
        }
    }
}
