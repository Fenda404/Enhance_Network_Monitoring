using System;

namespace Monitoring.Shared.DTOs;

public sealed class AgentEnrollmentAckDto
{
    public string RequestId { get; set; } = string.Empty;

    public string AgentId { get; set; } = string.Empty;

    public string KeyId { get; set; } = string.Empty;

    // ENROLLED, ALREADY_ENROLLED
    public string Status { get; set; } = "ENROLLED";

    public string Message { get; set; } = string.Empty;

    public DateTimeOffset EnrolledAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
