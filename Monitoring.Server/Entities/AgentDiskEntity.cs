
using System;

namespace Monitoring.Server.Entities
{
    public class AgentDiskEntity
    {
        public long Id { get; set; }

        public string AgentId { get; set; } = string.Empty;

        public string Path { get; set; } = string.Empty;

        public string Device { get; set; } = string.Empty;

        public long TotalBytes { get; set; }

        public long UsedBytes { get; set; }

        public long FreeBytes { get; set; }

        public double UsagePercent { get; set; }

        public DateTimeOffset UpdatedAt { get; set; }
            = DateTimeOffset.UtcNow;

        // Navigation property
        public AgentEntity? Agent { get; set; }
    }
}
