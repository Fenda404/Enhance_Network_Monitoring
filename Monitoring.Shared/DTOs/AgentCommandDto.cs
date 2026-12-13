using System;
using System.Collections.Generic;

namespace Monitoring.Shared.DTOs;

public sealed class AgentCommandDto
{
    public string CommandId { get; set; } = string.Empty;

    public string AgentId { get; set; } = string.Empty;

    // Supported: POLL_NOW, SET_INTERVAL, PING_AGENT, ROTATE_SESSION
    public string CommandType { get; set; } = string.Empty;

    public Dictionary<string, string> Parameters { get; set; } = new();

    public DateTimeOffset IssuedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    public string IssuedBy { get; set; } = "dashboard";
}
