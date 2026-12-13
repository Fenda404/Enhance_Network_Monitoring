using System;

namespace Monitoring.Shared.DTOs;

public sealed class AgentHeartbeatDto
{
    public string AgentId { get; set; } = string.Empty;

    public string SessionId { get; set; } = string.Empty;

    public string MessageId { get; set; } = string.Empty;

    public DateTimeOffset TimestampUtc { get; set; }

    public double IntervalSeconds { get; set; }

    public long UptimeSeconds { get; set; }
}
