
using System;

namespace Monitoring.Server.Entities
{
    public class AgentSessionEntity
    {
        public string AgentId { get; set; } = string.Empty;

        public string SessionId { get; set; } = string.Empty;

        public long LastSequence { get; set; }

        public DateTimeOffset StartedAt { get; set; }

        public DateTimeOffset LastSeen { get; set; }

        // Navigation property
        public AgentEntity? Agent { get; set; }
    }
}
