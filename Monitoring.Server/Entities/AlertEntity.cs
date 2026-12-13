
using System;

namespace Monitoring.Server.Entities
{
    public class AlertEntity
    {
        public long Id { get; set; }

        // Có thể null nếu sự kiện bảo mật
        // không xác định được Agent gửi bản tin.
        public string? AgentId { get; set; }

        public string AlertType { get; set; } = string.Empty;

        public string Severity { get; set; } = string.Empty;

        public string Message { get; set; } = string.Empty;

        public DateTimeOffset CreatedAt { get; set; }
            = DateTimeOffset.UtcNow;

        public bool IsResolved { get; set; }

        public DateTimeOffset? ResolvedAt { get; set; }

        // Navigation property
        public AgentEntity? Agent { get; set; }
        public string? ResourceKey { get; set; }
    }
}
