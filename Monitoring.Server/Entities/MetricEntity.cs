
using System;

namespace Monitoring.Server.Entities
{
    public class MetricEntity
    {
        public long Id { get; set; }

        public string AgentId { get; set; } = string.Empty;

        public DateTimeOffset Timestamp { get; set; }

        // CPU
        public double CpuUsage { get; set; }

        // RAM
        public double RamUsage { get; set; }

        public long RamTotalBytes { get; set; }

        public long RamAvailableBytes { get; set; }

        // Ổ đĩa chính
        public string DiskPath { get; set; } = string.Empty;

        public double? DiskUsage { get; set; }

        public long? DiskTotalBytes { get; set; }

        public long? DiskUsedBytes { get; set; }

        public long? DiskFreeBytes { get; set; }

        public double NetworkUploadBytesPerSecond { get; set; }
        public double NetworkDownloadBytesPerSecond { get; set; }
        public double? NetworkLatencyMs { get; set; }
        public double PacketLossPercent { get; set; }
        public string TopProcessesJson { get; set; } = "[]";

        // Navigation property
        public AgentEntity? Agent { get; set; }
    }
}
