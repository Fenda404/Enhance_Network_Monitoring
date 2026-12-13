using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace Monitoring.Shared.DTOs
{
    public class DiskMetricDto
    {
        [JsonPropertyName("diskPath")]
        public string Path { get; set; } = string.Empty;

        [JsonPropertyName("device")]
        public string Device { get; set; } = string.Empty;

        [JsonPropertyName("diskTotalBytes")]
        public long TotalBytes { get; set; }

        [JsonPropertyName("diskUsedBytes")]
        public long UsedBytes { get; set; }

        [JsonPropertyName("diskFreeBytes")]
        public long FreeBytes { get; set; }

        [JsonPropertyName("diskUsage")]
        public double UsagePercent { get; set; }

        [JsonIgnore]
        public double TotalGb =>
            Math.Round(TotalBytes / (1024.0 * 1024.0 * 1024.0), 2);

        [JsonIgnore]
        public double UsedGb =>
            Math.Round(UsedBytes / (1024.0 * 1024.0 * 1024.0), 2);

        [JsonIgnore]
        public double FreeGb =>
            Math.Round(FreeBytes / (1024.0 * 1024.0 * 1024.0), 2);
    }
}