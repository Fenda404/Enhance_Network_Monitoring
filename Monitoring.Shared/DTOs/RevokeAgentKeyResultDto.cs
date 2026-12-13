namespace Monitoring.Shared.DTOs;

public sealed class RevokeAgentKeyResultDto
{
    public string AgentId { get; set; } = string.Empty;

    public bool Revoked { get; set; }

    public bool DisconnectedActiveSession { get; set; }

    public bool RemovedFromDynamicRegistry { get; set; }

    public bool RemovedFromStaticRegistry { get; set; }

    public string Message { get; set; } = string.Empty;
}
