namespace Monitoring.Shared.DTOs;

public sealed class ProcessMetricDto
{
    public int Pid { get; set; }
    public string Name { get; set; } = string.Empty;
    public double CpuPercent { get; set; }
    public long MemoryBytes { get; set; }
    public double MemoryPercent { get; set; }
    [System.Text.Json.Serialization.JsonIgnore]
    public double MemoryMb => MemoryBytes / (1024.0 * 1024.0);
}
