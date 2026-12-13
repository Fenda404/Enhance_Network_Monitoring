using System.Collections.Generic;

namespace Monitoring.Shared.DTOs;

public sealed class SendAgentCommandRequestDto
{
    public string CommandType { get; set; } = string.Empty;

    public Dictionary<string, string> Parameters { get; set; } = new();
}
