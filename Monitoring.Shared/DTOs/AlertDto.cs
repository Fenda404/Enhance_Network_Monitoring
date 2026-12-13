
namespace Monitoring.Shared.DTOs;

public class AlertDto
{
    public long Id { get; set; }

    // Null đối với Security Alert không gắn với Agent.
    public string? AgentId { get; set; }

    public string AlertType { get; set; } = string.Empty;

    public string Severity { get; set; } = "WARNING";

    public string Message { get; set; } = string.Empty;

    // Phân biệt từng ổ đĩa, Service hoặc nguồn IP.
    public string? ResourceKey { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public bool IsResolved { get; set; }

    public DateTimeOffset? ResolvedAt { get; set; }
}
