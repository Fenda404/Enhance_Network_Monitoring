namespace Monitoring.Server.Configuration;

public sealed class WebhookOptions
{
    public string? Url { get; set; }
    public string? BearerToken { get; set; }
}

public sealed class MonitoringRetentionOptions
{
    public int MetricRetentionDays { get; set; } = 30;
    public int CleanupIntervalHours { get; set; } = 12;
    public int AuditLogRetentionDays { get; set; } = 365;
}
