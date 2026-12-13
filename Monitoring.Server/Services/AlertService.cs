
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

using Monitoring.Server.Configuration;
using Monitoring.Server.Notifications;
using Monitoring.Server.Data;
using Monitoring.Server.Entities;
using Monitoring.Shared.DTOs;
using Monitoring.Shared.Enums;

namespace Monitoring.Server.Services;

public class AlertService
{
    private readonly MonitoringDbContext _dbContext;
    private readonly AlertOptions _options;
    private readonly MonitoringNotificationService _notificationService;
    private readonly ILogger<AlertService> _logger;
    private readonly AlertWebhookQueue _webhookQueue;
    private readonly AuditLogService _auditLog;

    public AlertService(
        MonitoringDbContext dbContext,
        IOptions<AlertOptions> options,
        MonitoringNotificationService notificationService,
        AlertWebhookQueue webhookQueue,
        AuditLogService auditLog,
        ILogger<AlertService> logger)
    {
        _dbContext = dbContext;
        _options = options.Value;
        _notificationService = notificationService;
        _webhookQueue = webhookQueue;
        _auditLog = auditLog;
        _logger = logger;
    }

    // =====================================================
    // MAP ALERT ENTITY TO ALERT DTO
    // =====================================================

    private static AlertDto MapToDto(AlertEntity alert)
    {
        return new AlertDto
        {
            Id = alert.Id,
            AgentId = alert.AgentId,
            AlertType = alert.AlertType,
            Severity = alert.Severity,
            Message = alert.Message,
            ResourceKey = alert.ResourceKey,
            CreatedAt = alert.CreatedAt,
            IsResolved = alert.IsResolved,
            ResolvedAt = alert.ResolvedAt
        };
    }

    // =====================================================
    // CREATE OR UPDATE ALERT
    // =====================================================

    public async Task CreateOrUpdateAsync(
        string agentId,
        AlertType alertType,
        AlertSeverity severity,
        string message,
        string? resourceKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            throw new ArgumentException(
                "AgentId cannot be empty.",
                nameof(agentId));
        }

        if (string.IsNullOrWhiteSpace(message))
        {
            throw new ArgumentException(
                "Alert message cannot be empty.",
                nameof(message));
        }

        string alertTypeValue = alertType.ToString();
        string severityValue = severity.ToString();

        var alert = await _dbContext.Alerts
            .FirstOrDefaultAsync(
                a =>
                    a.AgentId == agentId &&
                    a.AlertType == alertTypeValue &&
                    a.ResourceKey == resourceKey &&
                    !a.IsResolved,
                cancellationToken);

        bool isNewAlert = alert == null;
        bool severityChanged = alert != null && !string.Equals(
            alert.Severity, severityValue, StringComparison.OrdinalIgnoreCase);

        if (alert != null)
        {
            // Update existing unresolved alert.
            alert.Severity = severityValue;
            alert.Message = message;

            _logger.LogInformation(
                "Updated alert {AlertType} for Agent {AgentId}, Resource {ResourceKey}",
                alertTypeValue,
                agentId,
                resourceKey);
        }
        else
        {
            // Create a new alert.
            alert = new AlertEntity
            {
                AgentId = agentId,
                AlertType = alertTypeValue,
                Severity = severityValue,
                Message = message,
                ResourceKey = resourceKey,
                CreatedAt = DateTimeOffset.UtcNow,
                IsResolved = false,
                ResolvedAt = null
            };

            await _dbContext.Alerts.AddAsync(
                alert,
                cancellationToken);

            _logger.LogWarning(
                "Created alert {AlertType} for Agent {AgentId}, Resource {ResourceKey}",
                alertTypeValue,
                agentId,
                resourceKey);
        }

        // Save PostgreSQL first.
        await _dbContext.SaveChangesAsync(cancellationToken);

        // Broadcast only after database save succeeds.
        var dto = MapToDto(alert);
        await _notificationService.PublishAlertUpdatedAsync(dto, cancellationToken);
        if (isNewAlert || severityChanged)
        {
            _webhookQueue.Enqueue(dto);
            await _auditLog.RecordAsync("system", isNewAlert ? "AlertCreated" : "AlertSeverityChanged",
                "Alert", alert.Id.ToString(),
                $"{alert.AlertType}/{alert.Severity}: {alert.Message}", cancellationToken);
        }
    }

    // =====================================================
    // RESOLVE ALERT
    // =====================================================

    public async Task ResolveAsync(
        string agentId,
        AlertType alertType,
        string? resourceKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(agentId))
            return;

        string alertTypeValue = alertType.ToString();

        var alerts = await _dbContext.Alerts
            .Where(a =>
                a.AgentId == agentId &&
                a.AlertType == alertTypeValue &&
                a.ResourceKey == resourceKey &&
                !a.IsResolved)
            .ToListAsync(cancellationToken);

        if (alerts.Count == 0)
            return;

        DateTimeOffset now = DateTimeOffset.UtcNow;

        foreach (var alert in alerts)
        {
            alert.IsResolved = true;
            alert.ResolvedAt = now;
        }

        // Save all resolved alerts first.
        await _dbContext.SaveChangesAsync(cancellationToken);

        _logger.LogInformation(
            "Resolved {Count} alert(s) of type {AlertType} for Agent {AgentId}, Resource {ResourceKey}",
            alerts.Count,
            alertTypeValue,
            agentId,
            resourceKey);

        // Notify Dashboard after successful database save.
        foreach (var alert in alerts)
        {
            var dto = MapToDto(alert);
            await _notificationService.PublishAlertUpdatedAsync(dto, cancellationToken);
            _webhookQueue.Enqueue(dto);
            await _auditLog.RecordAsync("system", "AlertResolved", "Alert",
                alert.Id.ToString(), $"Resolved {alert.AlertType} for Agent {alert.AgentId}.", cancellationToken);
        }
    }

    // =====================================================
    // AGENT OFFLINE ALERT
    // =====================================================

    public Task CreateAgentOfflineAlertAsync(
        string agentId,
        CancellationToken cancellationToken = default)
    {
        return CreateOrUpdateAsync(
            agentId,
            AlertType.AGENT_OFFLINE,
            AlertSeverity.CRITICAL,
            $"Agent {agentId} is offline.",
            resourceKey: null,
            cancellationToken: cancellationToken);
    }

    public Task ResolveAgentOfflineAlertAsync(
        string agentId,
        CancellationToken cancellationToken = default)
    {
        return ResolveAsync(
            agentId,
            AlertType.AGENT_OFFLINE,
            resourceKey: null,
            cancellationToken: cancellationToken);
    }

    // =====================================================
    // SECURITY ALERT
    // =====================================================

    public async Task CreateSecurityAlertAsync(
        string sourceIp,
        string reason,
        CancellationToken cancellationToken = default,
        string? agentId = null)
    {
        if (string.IsNullOrWhiteSpace(sourceIp))
            sourceIp = "Unknown";

        if (string.IsNullOrWhiteSpace(reason))
            reason = "Unspecified security event.";

        string? linkedAgentId = null;
        if (!string.IsNullOrWhiteSpace(agentId))
        {
            string trimmedAgentId = agentId.Trim();
            bool exists = await _dbContext.Agents
                .AsNoTracking()
                .AnyAsync(a => a.AgentId == trimmedAgentId, cancellationToken);
            if (exists)
                linkedAgentId = trimmedAgentId;
        }

        string resourceKey = linkedAgentId != null
            ? $"{sourceIp}|{linkedAgentId}"
            : sourceIp;

        int cooldownSeconds = Math.Max(
            0,
            _options.SecurityAlertCooldownSeconds);

        DateTimeOffset cutoffTime =
            DateTimeOffset.UtcNow.AddSeconds(-cooldownSeconds);

        bool recentlyCreated = await _dbContext.Alerts
            .AnyAsync(
                a =>
                    a.AlertType == AlertType.SECURITY.ToString() &&
                    a.ResourceKey == resourceKey &&
                    a.CreatedAt >= cutoffTime,
                cancellationToken);

        if (recentlyCreated)
        {
            _logger.LogInformation(
                "Security alert for {ResourceKey} skipped due to cooldown.",
                resourceKey);

            return;
        }

        var alert = new AlertEntity
        {
            AgentId = linkedAgentId,
            AlertType = AlertType.SECURITY.ToString(),
            Severity = AlertSeverity.CRITICAL.ToString(),
            Message = $"Security event from {sourceIp}: {reason}",
            ResourceKey = resourceKey,
            CreatedAt = DateTimeOffset.UtcNow,
            IsResolved = false,
            ResolvedAt = null
        };

        await _dbContext.Alerts.AddAsync(
            alert,
            cancellationToken);

        await _dbContext.SaveChangesAsync(cancellationToken);

        var securityDto = MapToDto(alert);
        await _notificationService.PublishAlertUpdatedAsync(
            securityDto,
            cancellationToken);
        _webhookQueue.Enqueue(securityDto);
        await _auditLog.RecordAsync(
            "system",
            "SecurityAlertCreated",
            "Alert",
            alert.Id.ToString(),
            $"Source {sourceIp} (Agent={linkedAgentId ?? "N/A"}): {reason}",
            cancellationToken);

        _logger.LogWarning(
            "Security alert created. Source IP: {SourceIp}, Agent: {AgentId}, Reason: {Reason}",
            sourceIp,
            linkedAgentId ?? "N/A",
            reason);
    }

    // =====================================================
    // RESOLVE ALERT BY ID
    // =====================================================

    public async Task<AlertDto?> ResolveByIdAsync(
        long alertId,
        CancellationToken cancellationToken = default)
    {
        if (alertId <= 0)
            return null;

        var alert = await _dbContext.Alerts
            .FirstOrDefaultAsync(
                a => a.Id == alertId,
                cancellationToken);

        if (alert == null)
            return null;

        // Không xử lý lại nếu Alert đã được giải quyết.
        if (alert.IsResolved)
        {
            return MapToDto(alert);
        }

        alert.IsResolved = true;
        alert.ResolvedAt = DateTimeOffset.UtcNow;

        // Lưu database trước khi gửi SignalR.
        await _dbContext.SaveChangesAsync(cancellationToken);
        await _auditLog.RecordAsync("dashboard", "AlertResolved", "Alert",
            alertId.ToString(), $"Resolved alert {alert.AlertType} for Agent {alert.AgentId}.", cancellationToken);
        _webhookQueue.Enqueue(MapToDto(alert));

        _logger.LogInformation(
            "Alert {AlertId} resolved successfully.",
            alertId);

        // Thông báo cho Dashboard sau khi lưu thành công.
        await _notificationService.PublishAlertUpdatedAsync(
            MapToDto(alert),
            cancellationToken);

        return MapToDto(alert);
    }

}
