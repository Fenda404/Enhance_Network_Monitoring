using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Monitoring.Shared.DTOs
{
    public class AgentMetricDto
    {
        // Thông tin định danh
        public string AgentId { get; set; } = string.Empty;
        public string SessionId { get; set; } = string.Empty;
        public long Sequence { get; set; }
        public string MessageId { get; set; } = string.Empty;

        // Thời gian
        public DateTimeOffset Timestamp { get; set; }

        // Thông tin máy tính
        public string Hostname { get; set; } = string.Empty;
        public string IpAddress { get; set; } = string.Empty;
        public string OperatingSystem { get; set; } = string.Empty;
        public string OsVersion { get; set; } = string.Empty;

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

        // Danh sách ổ đĩa
        public List<DiskMetricDto> Disks { get; set; } = new();

        // Kiểm tra dịch vụ TCP
        public List<ServiceMetricDto> Services { get; set; } = new();

        // Giám sát lưu lượng mạng
        public double NetworkUploadBytesPerSecond { get; set; }
        public double NetworkDownloadBytesPerSecond { get; set; }
        public double? NetworkLatencyMs { get; set; }
        public double PacketLossPercent { get; set; }
        public List<NetworkInterfaceMetricDto> NetworkInterfaces { get; set; } = new();

        // Top tiến trình sử dụng tài nguyên
        public List<ProcessMetricDto> TopProcesses { get; set; } = new();

        // Thuộc tính tính toán
        [JsonIgnore]
        public double RamTotalGb =>
            Math.Round(
                RamTotalBytes / (1024.0 * 1024.0 * 1024.0), 2);

        [JsonIgnore]
        public double RamUsedGb =>
            Math.Round(
                (RamTotalBytes - RamAvailableBytes) /
                (1024.0 * 1024.0 * 1024.0), 2);

        [JsonIgnore]
        public double? DiskTotalGb =>
            DiskTotalBytes.HasValue
                ? Math.Round(
                    DiskTotalBytes.Value /
                    (1024.0 * 1024.0 * 1024.0), 2)
                : null;
    }
}
