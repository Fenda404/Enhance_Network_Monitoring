
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

using Monitoring.Server.Configuration;
using Monitoring.Server.Data;
using Monitoring.Server.Services;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Workers;

public class AgentOfflineWorker : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly AgentStatusService _agentStatusService;
    private readonly MonitoringNotificationService _notificationService;
    private readonly AlertOptions _options;
    private readonly ILogger<AgentOfflineWorker> _logger;

    public AgentOfflineWorker(
        IServiceScopeFactory scopeFactory,
        AgentStatusService agentStatusService,
        MonitoringNotificationService notificationService,
        IOptions<AlertOptions> options,
        ILogger<AgentOfflineWorker> logger)
    {
        _scopeFactory = scopeFactory;
        _agentStatusService = agentStatusService;
        _notificationService = notificationService;
        _options = options.Value;
        _logger = logger;
    }

    // =====================================================
    // BACKGROUND WORKER
    // =====================================================

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        int intervalSeconds = Math.Max(
            1,
            _options.HeartbeatIntervalSeconds);

        _logger.LogInformation(
            "Agent Offline Worker started. Check interval: {Interval}s",
            intervalSeconds);

        using var timer = new PeriodicTimer(
            TimeSpan.FromSeconds(intervalSeconds));

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    await CheckOfflineAgentsAsync(stoppingToken);
                }
                catch (OperationCanceledException)
                    when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogError(
                        ex,
                        "An error occurred while checking offline agents.");
                }
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }

        _logger.LogInformation(
            "Agent Offline Worker stopped.");
    }

    // =====================================================
    // FIND POTENTIAL OFFLINE AGENTS
    // =====================================================

    private async Task CheckOfflineAgentsAsync(
        CancellationToken cancellationToken)
    {
        int offlineThresholdSeconds = Math.Max(
            1,
            _options.AgentOfflineThresholdSeconds);

        DateTimeOffset cutoffTime = DateTimeOffset.UtcNow
            .AddSeconds(-offlineThresholdSeconds);

        List<string> candidateAgentIds;

        // Create independent scope for database query.
        await using (var scope = _scopeFactory.CreateAsyncScope())
        {
            var dbContext = scope.ServiceProvider
                .GetRequiredService<MonitoringDbContext>();

            candidateAgentIds = await dbContext.Agents
                .AsNoTracking()
                .Where(agent =>
                    agent.IsOnline &&
                    agent.LastSeen < cutoffTime)
                .Select(agent => agent.AgentId)
                .ToListAsync(cancellationToken);
        }

        if (candidateAgentIds.Count == 0)
            return;

        _logger.LogInformation(
            "Found {Count} potential offline agent(s).",
            candidateAgentIds.Count);

        foreach (string agentId in candidateAgentIds)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                await ProcessAgentAsync(
                    agentId,
                    offlineThresholdSeconds,
                    cancellationToken);
            }
            catch (OperationCanceledException)
                when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    ex,
                    "Failed to process offline status for Agent {AgentId}.",
                    agentId);
            }
        }
    }

    // =====================================================
    // PROCESS ONE AGENT
    // =====================================================

    private async Task ProcessAgentAsync(
        string agentId,
        int offlineThresholdSeconds,
        CancellationToken cancellationToken)
    {
        // Synchronize with MonitoringService.
        using var processingLock =
            await _agentStatusService.AcquireProcessingLockAsync(
                agentId,
                cancellationToken);

        await using var scope = _scopeFactory.CreateAsyncScope();

        var dbContext = scope.ServiceProvider
            .GetRequiredService<MonitoringDbContext>();

        var alertService = scope.ServiceProvider
            .GetRequiredService<AlertService>();

        var agent = await dbContext.Agents
            .FirstOrDefaultAsync(
                a => a.AgentId == agentId,
                cancellationToken);

        if (agent == null)
            return;

        // Recheck current database status after acquiring lock.
        if (!agent.IsOnline)
            return;

        DateTimeOffset cutoffTime = DateTimeOffset.UtcNow
            .AddSeconds(-offlineThresholdSeconds);

        if (agent.LastSeen >= cutoffTime)
        {
            _logger.LogDebug(
                "Agent {AgentId} is still active. LastSeen: {LastSeen}",
                agentId,
                agent.LastSeen);

            return;
        }

        // ================================================
        // 1. MARK AGENT OFFLINE
        // ================================================

        agent.IsOnline = false;
        agent.UpdatedAt = DateTimeOffset.UtcNow;

        // Save state before notifying Dashboard.
        await dbContext.SaveChangesAsync(cancellationToken);

        _logger.LogWarning(
            "Agent {AgentId} marked as OFFLINE. LastSeen: {LastSeen}",
            agentId,
            agent.LastSeen);

        // ================================================
        // 2. LOAD CURRENT DISKS
        // ================================================

        var disks = await dbContext.AgentDisks
            .AsNoTracking()
            .Where(d => d.AgentId == agentId)
            .Select(d => new DiskMetricDto
            {
                Path = d.Path,
                Device = d.Device,
                TotalBytes = d.TotalBytes,
                UsedBytes = d.UsedBytes,
                FreeBytes = d.FreeBytes,
                UsagePercent = d.UsagePercent
            })
            .ToListAsync(cancellationToken);

        // ================================================
        // 3. LOAD CURRENT SERVICES
        // ================================================

        var services = await dbContext.AgentServices
            .AsNoTracking()
            .Where(s => s.AgentId == agentId)
            .Select(s => new ServiceMetricDto
            {
                Name = s.Name,
                Host = s.Host,
                Port = s.Port,
                Status = s.Status,
                ResponseTimeMs = s.ResponseTimeMs
            })
            .ToListAsync(cancellationToken);

        // ================================================
        // 4. PUBLISH AGENT STATUS
        // ================================================

        var statusDto = new AgentStatusDto
        {
            AgentId = agent.AgentId,
            Hostname = agent.Hostname,
            IpAddress = agent.IpAddress,
            OperatingSystem = agent.OperatingSystem,
            OsVersion = agent.OsVersion,

            LastCpuUsage = agent.LastCpuUsage,

            LastRamUsage = agent.LastRamUsage,
            LastRamTotalBytes = agent.LastRamTotalBytes,
            LastRamAvailableBytes = agent.LastRamAvailableBytes,

            LastDiskUsage = agent.LastDiskUsage,
            NetworkUploadBytesPerSecond = agent.NetworkUploadBytesPerSecond,
            NetworkDownloadBytesPerSecond = agent.NetworkDownloadBytesPerSecond,
            NetworkLatencyMs = agent.NetworkLatencyMs,
            PacketLossPercent = agent.PacketLossPercent,
            TopProcesses = SafeDeserialize<List<ProcessMetricDto>>(agent.LastTopProcessesJson),
            NetworkInterfaces = SafeDeserialize<List<NetworkInterfaceMetricDto>>(agent.LastNetworkInterfacesJson),

            IsOnline = false,
            LastSeen = agent.LastSeen,

            Disks = disks,
            Services = services
        };

        await _notificationService.PublishAgentStatusChangedAsync(
            statusDto,
            cancellationToken);

        // ================================================
        // 5. CREATE OFFLINE ALERT
        // ================================================

        await alertService.CreateAgentOfflineAlertAsync(
            agentId,
            cancellationToken);
    }
    private static T SafeDeserialize<T>(string? json) where T : new()
    {
        try { return string.IsNullOrWhiteSpace(json) ? new T() : JsonSerializer.Deserialize<T>(json) ?? new T(); }
        catch (JsonException) { return new T(); }
    }

}
