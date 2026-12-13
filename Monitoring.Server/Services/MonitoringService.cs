using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Monitoring.Server.Configuration;
using Monitoring.Server.Data;
using Monitoring.Server.Entities;
using Monitoring.Shared.DTOs;
using Monitoring.Shared.Enums;

namespace Monitoring.Server.Services
{
    public sealed class MonitoringService
    {
        private readonly MonitoringDbContext _dbContext;
        private readonly AgentStatusService _agentStatusService;
        private readonly AlertService _alertService;
        private readonly AlertOptions _alertOptions;
        private readonly ILogger<MonitoringService> _logger;
        private readonly MonitoringNotificationService _notificationService;

        public MonitoringService(
            MonitoringDbContext dbContext,
            AgentStatusService agentStatusService,
            AlertService alertService,
            MonitoringNotificationService notificationService,
            IOptions<AlertOptions> alertOptions,
            ILogger<MonitoringService> logger)
        {
            _dbContext = dbContext;
            _agentStatusService = agentStatusService;
            _alertService = alertService;
            _notificationService = notificationService;
            _alertOptions = alertOptions.Value;
            _logger = logger;
        }

        // =====================================================
        // MAIN PROCESSING METHOD
        // =====================================================

        public async Task ProcessMetricAsync(
            AgentMetricDto metric,
            string remoteIp,
            CancellationToken cancellationToken)
        {
            // Khóa riêng cho Agent đang xử lý.
            using var agentLease =
                await _agentStatusService.AcquireProcessingLockAsync(
                    metric.AgentId,
                    cancellationToken);

            DateTimeOffset receivedAt = DateTimeOffset.UtcNow;

            // =================================================
            // 1. FIND OR PREPARE AGENT
            // =================================================

            var agent = await _dbContext.Agents
                .SingleOrDefaultAsync(
                    x => x.AgentId == metric.AgentId,
                    cancellationToken);

            string? currentSessionId = agent?.CurrentSessionId;

            bool wasNewAgent = agent == null;

            bool wasOffline = agent != null && !agent.IsOnline;
    
           

            // =================================================
            // 2. VALIDATE SESSION METADATA
            // =================================================

            bool hasSession =
                !string.IsNullOrWhiteSpace(metric.SessionId);

            bool hasMessageId =
                !string.IsNullOrWhiteSpace(metric.MessageId);

            bool hasSequence = metric.Sequence > 0;

            bool hasAnySessionMetadata =
                hasSession ||
                hasMessageId ||
                metric.Sequence != 0;

            // Agent cũ chưa hỗ trợ Session metadata
            // chỉ được tiếp tục nếu trước đó chưa sử dụng
            // giao thức Session.
            if (!hasAnySessionMetadata)
            {
                if (!string.IsNullOrWhiteSpace(currentSessionId))
                {
                    throw new InvalidDataException(
                        "Session metadata is required for this Agent.");
                }
            }

            // Nếu đã sử dụng giao thức mới,
            // phải gửi đầy đủ cả ba trường.
            if (hasAnySessionMetadata &&
                (!hasSession || !hasMessageId || !hasSequence))
            {
                throw new InvalidDataException(
                    "SessionId, Sequence and MessageId must be provided together.");
            }

            // =================================================
            // 3. CHECK PERSISTED SESSION
            // =================================================

            AgentSessionEntity? session = null;

            long persistedLastSequence = 0;

            bool sessionAlreadyExists = false;

            if (hasAnySessionMetadata)
            {
                session = await _dbContext.AgentSessions
                    .SingleOrDefaultAsync(
                        x =>
                            x.AgentId == metric.AgentId &&
                            x.SessionId == metric.SessionId,
                        cancellationToken);

                sessionAlreadyExists = session != null;

                if (session != null)
                {
                    // Một Session đã tồn tại nhưng không phải
                    // Session hiện tại thì đây là Session cũ.
                    if (!string.Equals(
                        currentSessionId,
                        metric.SessionId,
                        StringComparison.Ordinal))
                    {
                        throw new InvalidDataException(
                            "Cannot reuse a previous SessionId.");
                    }

                    persistedLastSequence = session.LastSequence;
                }
                else if (string.Equals(
                    currentSessionId,
                    metric.SessionId,
                    StringComparison.Ordinal))
                {
                    throw new InvalidDataException(
                        "Current Session record is missing.");
                }
            }

            // =================================================
            // 4. VALIDATE REPLAY PROTECTION
            // =================================================

            if (!_agentStatusService.TryValidateMessage(
                metric,
                currentSessionId,
                persistedLastSequence,
                sessionAlreadyExists,
                out string rejectionReason))
            {
                throw new InvalidDataException(rejectionReason);
            }

            // =================================================
            // 5. CREATE OR UPDATE AGENT
            // =================================================

            if (agent == null)
            {
                agent = new AgentEntity
                {
                    AgentId = metric.AgentId,
                    CreatedAt = receivedAt
                };

                _dbContext.Agents.Add(agent);
            }

            agent.Hostname = metric.Hostname;
            agent.IpAddress = metric.IpAddress;
            agent.OperatingSystem = metric.OperatingSystem;
            agent.OsVersion = metric.OsVersion;

            agent.IsOnline = true;
            agent.LastSeen = receivedAt;

            agent.LastCpuUsage = metric.CpuUsage;

            agent.LastRamUsage = metric.RamUsage;
            agent.LastRamTotalBytes = metric.RamTotalBytes;
            agent.LastRamAvailableBytes =
                metric.RamAvailableBytes;

            agent.LastDiskUsage = metric.DiskUsage;
            agent.NetworkUploadBytesPerSecond = metric.NetworkUploadBytesPerSecond;
            agent.NetworkDownloadBytesPerSecond = metric.NetworkDownloadBytesPerSecond;
            agent.NetworkLatencyMs = metric.NetworkLatencyMs;
            agent.PacketLossPercent = metric.PacketLossPercent;
            agent.LastTopProcessesJson = JsonSerializer.Serialize(metric.TopProcesses);
            agent.LastNetworkInterfacesJson = JsonSerializer.Serialize(metric.NetworkInterfaces);

            agent.UpdatedAt = receivedAt;

            // =================================================
            // 6. UPDATE SESSION
            // =================================================

            if (hasAnySessionMetadata)
            {
                if (session == null)
                {
                    // Chỉ chấp nhận Session chưa từng được lưu.
                    session = new AgentSessionEntity
                    {
                        AgentId = metric.AgentId,
                        SessionId = metric.SessionId,
                        StartedAt = receivedAt,
                        LastSeen = receivedAt,
                        LastSequence = metric.Sequence
                    };

                    _dbContext.AgentSessions.Add(session);

                    agent.CurrentSessionId = metric.SessionId;
                }
                else
                {
                    session.LastSequence = metric.Sequence;
                    session.LastSeen = receivedAt;
                }
            }

            // =================================================
            // 7. SAVE METRIC HISTORY
            // =================================================

            var metricEntity = new MetricEntity
            {
                AgentId = metric.AgentId,
                Timestamp = metric.Timestamp,

                CpuUsage = metric.CpuUsage,

                RamUsage = metric.RamUsage,
                RamTotalBytes = metric.RamTotalBytes,
                RamAvailableBytes = metric.RamAvailableBytes,

                DiskPath = metric.DiskPath,
                DiskUsage = metric.DiskUsage,
                DiskTotalBytes = metric.DiskTotalBytes,
                DiskUsedBytes = metric.DiskUsedBytes,
                DiskFreeBytes = metric.DiskFreeBytes,
                NetworkUploadBytesPerSecond = metric.NetworkUploadBytesPerSecond,
                NetworkDownloadBytesPerSecond = metric.NetworkDownloadBytesPerSecond,
                NetworkLatencyMs = metric.NetworkLatencyMs,
                PacketLossPercent = metric.PacketLossPercent,
                TopProcessesJson = JsonSerializer.Serialize(metric.TopProcesses)
            };

            _dbContext.Metrics.Add(metricEntity);

            // =================================================
            // 8. SYNCHRONIZE DISKS
            // =================================================

            await SyncDisksAsync(
                metric,
                receivedAt,
                cancellationToken);

            // =================================================
            // 9. SYNCHRONIZE SERVICES
            // =================================================

            await SyncServicesAsync(
                metric,
                receivedAt,
                cancellationToken);

            // =================================================
            // 10. SAVE DATABASE
            // =================================================

            await _dbContext.SaveChangesAsync(
                cancellationToken);

            // Chỉ cập nhật trạng thái trong RAM
            // sau khi lưu PostgreSQL thành công.
            _agentStatusService.MarkAccepted(
                metric,
                receivedAt);

            _logger.LogInformation(
                "Monitoring data saved successfully. " +
                "Agent: {AgentId}, Remote IP: {RemoteIp}, " +
                "Timestamp: {Timestamp}.",
                metric.AgentId,
                remoteIp,
                metric.Timestamp);

            // =================================================
            // 11. PROCESS ALERTS
            // =================================================

            await ProcessAlertsAsync(
                         metric,
                         wasNewAgent,
                         wasOffline,
                         cancellationToken);

            // ==========================================
            // 12. PUBLISH SIGNALR NOTIFICATIONS
            // ==========================================

            // Gửi Metric mới sau khi PostgreSQL đã lưu thành công.
            await _notificationService.PublishMetricUpdatedAsync(
                metric,
                cancellationToken);

            // Chỉ gửi trạng thái khi Agent mới xuất hiện
            // hoặc thực sự chuyển từ Offline sang Online.
            if (wasNewAgent || wasOffline)
            {
                var statusDto = new AgentStatusDto
                {
                    AgentId = metric.AgentId,
                    Hostname = metric.Hostname,
                    IpAddress = metric.IpAddress,
                    OperatingSystem = metric.OperatingSystem,
                    OsVersion = metric.OsVersion,

                    LastCpuUsage = metric.CpuUsage,

                    LastRamUsage = metric.RamUsage,
                    LastRamTotalBytes = metric.RamTotalBytes,
                    LastRamAvailableBytes = metric.RamAvailableBytes,

                    LastDiskUsage = metric.DiskUsage,
                    NetworkUploadBytesPerSecond = metric.NetworkUploadBytesPerSecond,
                    NetworkDownloadBytesPerSecond = metric.NetworkDownloadBytesPerSecond,
                    NetworkLatencyMs = metric.NetworkLatencyMs,
                    PacketLossPercent = metric.PacketLossPercent,
                    TopProcesses = metric.TopProcesses ?? new List<ProcessMetricDto>(),
                    NetworkInterfaces = metric.NetworkInterfaces ?? new List<NetworkInterfaceMetricDto>(),

                    IsOnline = true,
                    LastSeen = receivedAt,

                    Disks = metric.Disks ?? new List<DiskMetricDto>(),
                    Services = metric.Services ?? new List<ServiceMetricDto>()
                };

                await _notificationService.PublishAgentStatusChangedAsync(
                    statusDto,
                    cancellationToken);
            }


        }

        // =====================================================
        // HEARTBEAT PROCESSING (LIGHTWEIGHT, NO METRIC ROW)
        // =====================================================

        public async Task ProcessHeartbeatAsync(
            AgentHeartbeatDto heartbeat,
            string remoteIp,
            CancellationToken cancellationToken)
        {
            using var agentLease =
                await _agentStatusService.AcquireProcessingLockAsync(
                    heartbeat.AgentId,
                    cancellationToken);

            DateTimeOffset receivedAt = DateTimeOffset.UtcNow;

            var agent = await _dbContext.Agents
                .SingleOrDefaultAsync(
                    x => x.AgentId == heartbeat.AgentId,
                    cancellationToken);

            if (agent == null)
            {
                _logger.LogDebug(
                    "Heartbeat received from unregistered Agent {AgentId} ({RemoteIp}) before initial metric.",
                    heartbeat.AgentId, remoteIp);
                return;
            }

            bool wasOffline = !agent.IsOnline;

            agent.IsOnline = true;
            agent.LastSeen = receivedAt;
            agent.UpdatedAt = receivedAt;

            await _dbContext.SaveChangesAsync(cancellationToken);
            _agentStatusService.UpdateLastSeen(heartbeat.AgentId, receivedAt);

            _logger.LogDebug(
                "Heartbeat received from Agent {AgentId} ({RemoteIp}) | interval={Interval}s | uptime={Uptime}s.",
                heartbeat.AgentId, remoteIp, heartbeat.IntervalSeconds, heartbeat.UptimeSeconds);

            if (wasOffline)
            {
                await ExecuteAlertSafelyAsync(
                    "Agent online recovery (heartbeat)",
                    () => _alertService.ResolveAgentOfflineAlertAsync(
                        agent.AgentId,
                        cancellationToken),
                    cancellationToken);

                var disks = await _dbContext.AgentDisks
                    .AsNoTracking()
                    .Where(d => d.AgentId == agent.AgentId)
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

                var services = await _dbContext.AgentServices
                    .AsNoTracking()
                    .Where(s => s.AgentId == agent.AgentId)
                    .Select(s => new ServiceMetricDto
                    {
                        Name = s.Name,
                        Host = s.Host,
                        Port = s.Port,
                        Status = s.Status,
                        ResponseTimeMs = s.ResponseTimeMs
                    })
                    .ToListAsync(cancellationToken);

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
                    IsOnline = true,
                    LastSeen = receivedAt,
                    Disks = disks,
                    Services = services
                };

                await _notificationService.PublishAgentStatusChangedAsync(
                    statusDto,
                    cancellationToken);
            }
        }

        private static T SafeDeserialize<T>(string? json) where T : new()
        {
            try
            {
                return string.IsNullOrWhiteSpace(json)
                    ? new T()
                    : JsonSerializer.Deserialize<T>(json) ?? new T();
            }
            catch (JsonException)
            {
                return new T();
            }
        }

        // =====================================================
        // PROCESS ALL ALERTS
        // =====================================================

        private async Task ProcessAlertsAsync(
            AgentMetricDto metric,
            bool wasNewAgent,
            bool wasOffline,
            CancellationToken cancellationToken)
        {
            AgentAlertThresholdOverride? agentOverride =
                _alertOptions.AgentOverrides.TryGetValue(metric.AgentId, out var configuredOverride)
                    ? configuredOverride
                    : null;

            // CPU alert.
            await ExecuteAlertSafelyAsync(
                "CPU",
                () => ProcessThresholdAlertAsync(
                    metric.AgentId,
                    AlertType.CPU,
                    metric.CpuUsage,
                    agentOverride?.CpuWarningThreshold ?? _alertOptions.CpuWarningThreshold,
                    agentOverride?.CpuCriticalThreshold ?? _alertOptions.CpuCriticalThreshold,
                    "CPU usage",
                    null,
                    cancellationToken,
                    "%"),
                cancellationToken);

            // RAM alert.
            await ExecuteAlertSafelyAsync(
                "RAM",
                () => ProcessThresholdAlertAsync(
                    metric.AgentId,
                    AlertType.RAM,
                    metric.RamUsage,
                    agentOverride?.RamWarningThreshold ?? _alertOptions.RamWarningThreshold,
                    agentOverride?.RamCriticalThreshold ?? _alertOptions.RamCriticalThreshold,
                    "RAM usage",
                    null,
                    cancellationToken,
                    "%"),
                cancellationToken);

            // Disk alerts.
            await ProcessDiskAlertsAsync(
                metric,
                cancellationToken);

            // Network quality alerts.
            double latencyWarning = agentOverride?.NetworkLatencyWarningThresholdMs
                ?? _alertOptions.NetworkLatencyWarningThresholdMs;
            double latencyCritical = agentOverride?.NetworkLatencyCriticalThresholdMs
                ?? _alertOptions.NetworkLatencyCriticalThresholdMs;
            if (metric.NetworkLatencyMs.HasValue)
            {
                await ExecuteAlertSafelyAsync("Network latency", () =>
                    ProcessThresholdAlertAsync(metric.AgentId, AlertType.NETWORK_LATENCY,
                        metric.NetworkLatencyMs.Value, latencyWarning, latencyCritical,
                        "Network latency", null, cancellationToken, " ms"), cancellationToken);
            }

            double packetWarning = agentOverride?.PacketLossWarningThresholdPercent
                ?? _alertOptions.PacketLossWarningThresholdPercent;
            double packetCritical = agentOverride?.PacketLossCriticalThresholdPercent
                ?? _alertOptions.PacketLossCriticalThresholdPercent;
            await ExecuteAlertSafelyAsync("Packet loss", () =>
                ProcessThresholdAlertAsync(metric.AgentId, AlertType.PACKET_LOSS,
                    metric.PacketLossPercent, packetWarning, packetCritical,
                    "Packet loss", null, cancellationToken, "%"), cancellationToken);

            // Service alerts.
            double serviceSlowThreshold = agentOverride?.ServiceSlowResponseThresholdMs
                ?? _alertOptions.ServiceSlowResponseThresholdMs;
            await ProcessServiceAlertsAsync(
                metric,
                serviceSlowThreshold,
                cancellationToken);

            // Chỉ giải quyết cảnh báo Offline khi Agent
            // thực sự chuyển từ Offline sang Online.
            if (wasOffline)
            {
                await ExecuteAlertSafelyAsync(
                    "Agent online recovery",
                    () => _alertService.ResolveAgentOfflineAlertAsync(
                        metric.AgentId,
                        cancellationToken),
                    cancellationToken);
            }

            // Ghi nhận sự kiện mức INFO khi có Agent mới gia nhập hệ thống lần đầu.
            if (wasNewAgent)
            {
                await ExecuteAlertSafelyAsync(
                    "New agent registered",
                    () => _alertService.CreateOrUpdateAsync(
                        metric.AgentId,
                        AlertType.SYSTEM,
                        AlertSeverity.INFO,
                        $"New agent '{metric.AgentId}' ({metric.Hostname} - {metric.IpAddress}) joined the monitoring network.",
                        resourceKey: "NEW_AGENT",
                        cancellationToken),
                    cancellationToken);
            }
        }

        // =====================================================
        // PROCESS THRESHOLD ALERTS (CPU / RAM / DISK / LATENCY / PACKET LOSS)
        // =====================================================

        private async Task ProcessThresholdAlertAsync(
            string agentId,
            AlertType alertType,
            double value,
            double warningThreshold,
            double criticalThreshold,
            string metricLabel,
            string? resourceKey,
            CancellationToken cancellationToken,
            string unit = "%")
        {
            AlertSeverity? severity = null;

            if (value >= criticalThreshold)
            {
                severity = AlertSeverity.CRITICAL;
            }
            else if (value >= warningThreshold)
            {
                severity = AlertSeverity.WARNING;
            }

            if (severity == null)
            {
                await _alertService.ResolveAsync(
                    agentId,
                    alertType,
                    resourceKey,
                    cancellationToken);

                return;
            }

            string valueText = value.ToString("F1", CultureInfo.InvariantCulture);
            string warningText = warningThreshold.ToString("G", CultureInfo.InvariantCulture);
            string criticalText = criticalThreshold.ToString("G", CultureInfo.InvariantCulture);

            string message =
                $"{metricLabel} is {valueText}{unit} " +
                $"(Warning: {warningText}{unit}, Critical: {criticalText}{unit}).";

            await _alertService.CreateOrUpdateAsync(
                agentId,
                alertType,
                severity.Value,
                message,
                resourceKey,
                cancellationToken);
        }

        // =====================================================
        // PROCESS DISK ALERTS
        // =====================================================

        private async Task ProcessDiskAlertsAsync(
            AgentMetricDto metric,
            CancellationToken cancellationToken)
        {
            var reportedDisks = GetReportedDisks(metric);

            // Không có dữ liệu Disk thì không tự động
            // giải quyết các cảnh báo cũ.
            if (reportedDisks.Count == 0)
                return;

            var incomingPaths = new HashSet<string>(
                StringComparer.Ordinal);

            foreach (var disk in reportedDisks)
            {
                cancellationToken.ThrowIfCancellationRequested();

                incomingPaths.Add(disk.Path);

                string diskPath = disk.Path;

                await ExecuteAlertSafelyAsync(
                    $"Disk {diskPath}",
                    () => ProcessThresholdAlertAsync(
                        metric.AgentId,
                        AlertType.DISK,
                        disk.UsagePercent,
                        (_alertOptions.AgentOverrides.TryGetValue(metric.AgentId, out var diskOverride) ? diskOverride.DiskWarningThreshold : null) ?? _alertOptions.DiskWarningThreshold,
                        (_alertOptions.AgentOverrides.TryGetValue(metric.AgentId, out var diskCriticalOverride) ? diskCriticalOverride.DiskCriticalThreshold : null) ?? _alertOptions.DiskCriticalThreshold,
                        $"Disk {diskPath} usage",
                        diskPath,
                        cancellationToken,
                        "%"),
                    cancellationToken);
            }

            // Giải quyết cảnh báo của ổ đĩa
            // không còn được Agent báo cáo.
            await ExecuteAlertSafelyAsync(
                "Resolve removed disk alerts",
                async () =>
                {
                    var activeDiskAlertKeys =
                        await _dbContext.Alerts
                            .AsNoTracking()
                            .Where(a =>
                                a.AgentId == metric.AgentId &&
                                a.AlertType == AlertType.DISK.ToString() &&
                                !a.IsResolved &&
                                a.ResourceKey != null)
                            .Select(a => a.ResourceKey!)
                            .Distinct()
                            .ToListAsync(cancellationToken);

                    foreach (string resourceKey in activeDiskAlertKeys)
                    {
                        if (incomingPaths.Contains(resourceKey))
                            continue;

                        await _alertService.ResolveAsync(
                            metric.AgentId,
                            AlertType.DISK,
                            resourceKey,
                            cancellationToken);
                    }
                },
                cancellationToken);
        }

        // =====================================================
        // PROCESS SERVICE ALERTS
        // =====================================================

        private async Task ProcessServiceAlertsAsync(
            AgentMetricDto metric,
            double slowResponseThresholdMs,
            CancellationToken cancellationToken)
        {
            var incomingResourceKeys =
                new HashSet<string>(StringComparer.Ordinal);

            foreach (var service in metric.Services)
            {
                cancellationToken.ThrowIfCancellationRequested();

                string name = service.Name.Trim();
                string host = service.Host.Trim();

                string resourceKey = BuildServiceResourceKey(
                    name,
                    host,
                    service.Port);

                incomingResourceKeys.Add(resourceKey);

                string status = service.Status.Trim();

                // ---------------------------------------------
                // SERVICE UP
                // ---------------------------------------------

                if (string.Equals(
                    status,
                    "UP",
                    StringComparison.OrdinalIgnoreCase))
                {
                    double responseTimeMs = Convert.ToDouble(
                        service.ResponseTimeMs,
                        CultureInfo.InvariantCulture);

                    if (responseTimeMs >= slowResponseThresholdMs)
                    {
                        string message =
                            $"Service '{name}' is responding slowly: " +
                            $"{responseTimeMs.ToString("F1", CultureInfo.InvariantCulture)} ms " +
                            $"(threshold: {slowResponseThresholdMs.ToString("F1", CultureInfo.InvariantCulture)} ms).";

                        await ExecuteAlertSafelyAsync(
                            $"Slow service {name}",
                            () => _alertService.CreateOrUpdateAsync(
                                metric.AgentId,
                                AlertType.SERVICE,
                                AlertSeverity.WARNING,
                                message,
                                resourceKey,
                                cancellationToken),
                            cancellationToken);
                    }
                    else
                    {
                        await ExecuteAlertSafelyAsync(
                            $"Service {name} recovery",
                            () => _alertService.ResolveAsync(
                                metric.AgentId,
                                AlertType.SERVICE,
                                resourceKey,
                                cancellationToken),
                            cancellationToken);
                    }

                    continue;
                }

                // ---------------------------------------------
                // SERVICE DOWN / UNKNOWN
                // ---------------------------------------------

                AlertSeverity? severity = null;

                if (string.Equals(
                    status,
                    "DOWN",
                    StringComparison.OrdinalIgnoreCase))
                {
                    severity = AlertSeverity.CRITICAL;
                }
                else if (string.Equals(
                    status,
                    "DEGRADED",
                    StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(
                    status,
                    "UNKNOWN",
                    StringComparison.OrdinalIgnoreCase))
                {
                    severity = AlertSeverity.WARNING;
                }

                // Trạng thái không hợp lệ thì không tạo
                // hoặc giải quyết cảnh báo.
                if (severity == null)
                {
                    _logger.LogWarning(
                        "Unknown service status. Agent: {AgentId}, " +
                        "Service: {ServiceName}, Status: {Status}",
                        metric.AgentId,
                        name,
                        status);

                    continue;
                }

                string serviceMessage =
                    $"Service '{name}' at {host}:{service.Port} " +
                    $"has status {status}.";

                await ExecuteAlertSafelyAsync(
                    $"Service {name}",
                    () => _alertService.CreateOrUpdateAsync(
                        metric.AgentId,
                        AlertType.SERVICE,
                        severity.Value,
                        serviceMessage,
                        resourceKey,
                        cancellationToken),
                    cancellationToken);
            }

            // ---------------------------------------------
            // RESOLVE REMOVED SERVICE ALERTS
            // ---------------------------------------------

            await ExecuteAlertSafelyAsync(
                "Resolve removed service alerts",
                async () =>
                {
                    var activeServiceAlertKeys =
                        await _dbContext.Alerts
                            .AsNoTracking()
                            .Where(a =>
                                a.AgentId == metric.AgentId &&
                                a.AlertType == AlertType.SERVICE.ToString() &&
                                !a.IsResolved &&
                                a.ResourceKey != null)
                            .Select(a => a.ResourceKey!)
                            .Distinct()
                            .ToListAsync(cancellationToken);

                    foreach (string resourceKey in activeServiceAlertKeys)
                    {
                        if (incomingResourceKeys.Contains(resourceKey))
                            continue;

                        await _alertService.ResolveAsync(
                            metric.AgentId,
                            AlertType.SERVICE,
                            resourceKey,
                            cancellationToken);
                    }
                },
                cancellationToken);
        }

        // =====================================================
        // BUILD SERVICE RESOURCE KEY
        // =====================================================

        private static string BuildServiceResourceKey(
            string name,
            string host,
            int port)
        {
            return $"{name}|{host}|{port}";
        }

        // =====================================================
        // SAFE ALERT EXECUTION
        // =====================================================

        private async Task ExecuteAlertSafelyAsync(
            string operation,
            Func<Task> action,
            CancellationToken cancellationToken)
        {
            try
            {
                await action();
            }
            catch (OperationCanceledException)
                when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                // Dữ liệu Metric đã được lưu thành công trước đó.
                // Xóa trạng thái tracking để các thao tác tiếp theo
                // không bị ảnh hưởng bởi entity đang lỗi.
                _dbContext.ChangeTracker.Clear();

                _logger.LogError(
                    ex,
                    "Alert operation failed: {Operation}.",
                    operation);
            }
        }

        // =====================================================
        // GET REPORTED DISKS
        // =====================================================

        private static List<DiskMetricDto> GetReportedDisks(
            AgentMetricDto metric)
        {
            var reportedDisks = new List<DiskMetricDto>();

            // Ưu tiên danh sách nhiều ổ đĩa.
            if (metric.Disks.Count > 0)
            {
                reportedDisks.AddRange(metric.Disks);
                return reportedDisks;
            }

            // Tương thích Agent phiên bản cũ.
            bool hasCompleteDiskData =
                metric.DiskTotalBytes.HasValue &&
                metric.DiskUsedBytes.HasValue &&
                metric.DiskFreeBytes.HasValue &&
                metric.DiskUsage.HasValue;

            if (!hasCompleteDiskData)
                return reportedDisks;

            reportedDisks.Add(new DiskMetricDto
            {
                Path = metric.DiskPath,
                Device = metric.DiskPath,

                TotalBytes = metric.DiskTotalBytes!.Value,
                UsedBytes = metric.DiskUsedBytes!.Value,
                FreeBytes = metric.DiskFreeBytes!.Value,

                UsagePercent = metric.DiskUsage!.Value
            });

            return reportedDisks;
        }

        // =====================================================
        // SYNCHRONIZE DISKS
        // =====================================================

        private async Task SyncDisksAsync(
            AgentMetricDto metric,
            DateTimeOffset updatedAt,
            CancellationToken cancellationToken)
        {
            var reportedDisks = GetReportedDisks(metric);

            if (reportedDisks.Count == 0)
                return;

            // Kiểm tra đường dẫn trùng.
            var incomingPaths = new HashSet<string>(
                StringComparer.Ordinal);

            foreach (var disk in reportedDisks)
            {
                if (!incomingPaths.Add(disk.Path))
                {
                    throw new InvalidDataException(
                        $"Duplicate disk path: {disk.Path}");
                }
            }

            var existingDisks = await _dbContext.AgentDisks
                .Where(x => x.AgentId == metric.AgentId)
                .ToListAsync(cancellationToken);

            var existingByPath = existingDisks.ToDictionary(
                x => x.Path,
                StringComparer.Ordinal);

            foreach (var disk in reportedDisks)
            {
                string device = string.IsNullOrWhiteSpace(disk.Device)
                    ? disk.Path
                    : disk.Device.Trim();

                if (existingByPath.TryGetValue(
                    disk.Path,
                    out var existing))
                {
                    existing.Device = device;
                    existing.TotalBytes = disk.TotalBytes;
                    existing.UsedBytes = disk.UsedBytes;
                    existing.FreeBytes = disk.FreeBytes;
                    existing.UsagePercent = disk.UsagePercent;
                    existing.UpdatedAt = updatedAt;
                }
                else
                {
                    _dbContext.AgentDisks.Add(
                        new AgentDiskEntity
                        {
                            AgentId = metric.AgentId,
                            Path = disk.Path,
                            Device = device,
                            TotalBytes = disk.TotalBytes,
                            UsedBytes = disk.UsedBytes,
                            FreeBytes = disk.FreeBytes,
                            UsagePercent = disk.UsagePercent,
                            UpdatedAt = updatedAt
                        });
                }
            }

            // Xóa ổ đĩa không còn được báo cáo.
            foreach (var existing in existingDisks)
            {
                if (!incomingPaths.Contains(existing.Path))
                {
                    _dbContext.AgentDisks.Remove(existing);
                }
            }
        }

        // =====================================================
        // SYNCHRONIZE SERVICES
        // =====================================================

        private async Task SyncServicesAsync(
            AgentMetricDto metric,
            DateTimeOffset updatedAt,
            CancellationToken cancellationToken)
        {
            var existingServices = await _dbContext.AgentServices
                .Where(x => x.AgentId == metric.AgentId)
                .ToListAsync(cancellationToken);

            var existingByKey = existingServices.ToDictionary(
                x => (x.Name, x.Host, x.Port));

            var incomingKeys =
                new HashSet<(string Name, string Host, int Port)>();

            foreach (var service in metric.Services)
            {
                string name = service.Name.Trim();
                string host = service.Host.Trim();

                var key = (name, host, service.Port);

                if (!incomingKeys.Add(key))
                {
                    throw new InvalidDataException(
                        $"Duplicate service configuration: " +
                        $"{name} ({host}:{service.Port}).");
                }

                if (existingByKey.TryGetValue(
                    key,
                    out var existing))
                {
                    existing.Status = service.Status;
                    existing.ResponseTimeMs =
                        service.ResponseTimeMs;

                    existing.UpdatedAt = updatedAt;
                }
                else
                {
                    _dbContext.AgentServices.Add(
                        new AgentServiceEntity
                        {
                            AgentId = metric.AgentId,
                            Name = name,
                            Host = host,
                            Port = service.Port,
                            Status = service.Status,
                            ResponseTimeMs = service.ResponseTimeMs,
                            UpdatedAt = updatedAt
                        });
                }
            }

            // Xóa dịch vụ không còn trong cấu hình Agent.
            foreach (var existing in existingServices)
            {
                var key = (
                    existing.Name,
                    existing.Host,
                    existing.Port);

                if (!incomingKeys.Contains(key))
                {
                    _dbContext.AgentServices.Remove(existing);
                }
            }
        }
    }
}
