using System;

namespace Monitoring.Shared.DTOs;

public sealed class AgentCommandAckDto
{
    public string CommandId { get; set; } = string.Empty;

    public string AgentId { get; set; } = string.Empty;

    public string CommandType { get; set; } = string.Empty;

    // SUCCEEDED, REJECTED, FAILED
    public string Status { get; set; } = "SUCCEEDED";

    public string Message { get; set; } = string.Empty;

    public DateTimeOffset ExecutedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
