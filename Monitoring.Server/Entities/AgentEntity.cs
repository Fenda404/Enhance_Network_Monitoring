
using System;
using System.Collections.Generic;

namespace Monitoring.Server.Entities
{
    public class AgentEntity
    {
        // Khóa chính
        public string AgentId { get; set; } = string.Empty;

        // Thông tin máy tính
        public string Hostname { get; set; } = string.Empty;

        public string IpAddress { get; set; } = string.Empty;

        public string OperatingSystem { get; set; } = string.Empty;

        public string OsVersion { get; set; } = string.Empty;

        // Session hiện tại của Agent
        public string? CurrentSessionId { get; set; }

        // Trạng thái hiện tại
        public bool IsOnline { get; set; }

        public DateTimeOffset? LastSeen { get; set; }

        // Thông số mới nhất
        public double LastCpuUsage { get; set; }

        public double LastRamUsage { get; set; }

        public long LastRamTotalBytes { get; set; }

        public long LastRamAvailableBytes { get; set; }

        public double? LastDiskUsage { get; set; }

        public double NetworkUploadBytesPerSecond { get; set; }
        public double NetworkDownloadBytesPerSecond { get; set; }
        public double? NetworkLatencyMs { get; set; }
        public double PacketLossPercent { get; set; }
        public string LastTopProcessesJson { get; set; } = "[]";
        public string LastNetworkInterfacesJson { get; set; } = "[]";

        // Thời điểm tạo và cập nhật
        public DateTimeOffset CreatedAt { get; set; }
            = DateTimeOffset.UtcNow;

        public DateTimeOffset UpdatedAt { get; set; }
            = DateTimeOffset.UtcNow;

        // Navigation properties
        public ICollection<MetricEntity> Metrics { get; set; }
            = new List<MetricEntity>();

        public ICollection<AgentDiskEntity> Disks { get; set; }
            = new List<AgentDiskEntity>();

        public ICollection<AgentServiceEntity> Services { get; set; }
            = new List<AgentServiceEntity>();

        public ICollection<AlertEntity> Alerts { get; set; }
            = new List<AlertEntity>();

        public ICollection<AgentSessionEntity> Sessions { get; set; }
            = new List<AgentSessionEntity>();
    }
}
