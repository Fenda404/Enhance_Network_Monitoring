namespace Monitoring.Shared.DTOs;

public sealed class AgentEnrollmentRequestDto
{
    public string AgentId { get; set; } = string.Empty;

    public string KeyId { get; set; } = string.Empty;

    public string EnrollmentToken { get; set; } = string.Empty;

    public string AgentPublicKeyPem { get; set; } = string.Empty;

    public string Hostname { get; set; } = string.Empty;

    public string OperatingSystem { get; set; } = string.Empty;
}
