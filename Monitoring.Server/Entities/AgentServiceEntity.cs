
using System;

namespace Monitoring.Server.Entities
{
    public class AgentServiceEntity
    {
        public long Id { get; set; }

        public string AgentId { get; set; } = string.Empty;

        public string Name { get; set; } = string.Empty;

        public string Host { get; set; } = string.Empty;

        public int Port { get; set; }

        public string Status { get; set; } = "UNKNOWN";

        public double ResponseTimeMs { get; set; }

        public DateTimeOffset UpdatedAt { get; set; }
            = DateTimeOffset.UtcNow;

        // Navigation property
        public AgentEntity? Agent { get; set; }
    }
}
