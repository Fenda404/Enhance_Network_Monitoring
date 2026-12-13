using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Monitoring.Shared.DTOs
{
    public class AgentStatusDto
    {
        // Thông tin máy tính
        public string AgentId { get; set; } = string.Empty;

        public string Hostname { get; set; } = string.Empty;

        public string IpAddress { get; set; } = string.Empty;

        public string OperatingSystem { get; set; } = string.Empty;

        public string OsVersion { get; set; } = string.Empty;

        // CPU
        public double LastCpuUsage { get; set; }

        // RAM
        public double LastRamUsage { get; set; }

        public long LastRamTotalBytes { get; set; }

        public long LastRamAvailableBytes { get; set; }

        // Ổ đĩa
        public double? LastDiskUsage { get; set; }

        // Trạng thái Agent
        public bool IsOnline { get; set; }

        public DateTimeOffset? LastSeen { get; set; }
        // Dịch vụ mạng
        public List<ServiceMetricDto> Services { get; set; } = new();

        // Danh sách ổ đĩa
        public List<DiskMetricDto> Disks { get; set; } = new();

        // Mạng và độ trễ mới nhất
        public double NetworkUploadBytesPerSecond { get; set; }
        public double NetworkDownloadBytesPerSecond { get; set; }
        public double? NetworkLatencyMs { get; set; }
        public double PacketLossPercent { get; set; }
        public List<NetworkInterfaceMetricDto> NetworkInterfaces { get; set; } = new();
        public List<ProcessMetricDto> TopProcesses { get; set; } = new();

        // Thuộc tính RAM tính toán
        [JsonIgnore]
        public double LastRamTotalGb =>
            Math.Round(
                LastRamTotalBytes / (1024.0 * 1024.0 * 1024.0), 2);

        [JsonIgnore]
        public double LastRamUsedGb =>
            Math.Round(
                (LastRamTotalBytes - LastRamAvailableBytes) /
                (1024.0 * 1024.0 * 1024.0), 2);
    }
}