namespace Monitoring.Shared.DTOs;

public sealed class NetworkInterfaceMetricDto
{
    public string Name { get; set; } = string.Empty;
    public bool IsUp { get; set; }
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public double UploadBytesPerSecond { get; set; }
    public double DownloadBytesPerSecond { get; set; }
}
