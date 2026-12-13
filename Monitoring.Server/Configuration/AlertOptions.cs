
namespace Monitoring.Server.Configuration;

public class AlertOptions
{
    // CPU thresholds (%)
    public double CpuWarningThreshold { get; set; } = 90;
    public double CpuCriticalThreshold { get; set; } = 95;

    // RAM thresholds (%)
    public double RamWarningThreshold { get; set; } = 90;
    public double RamCriticalThreshold { get; set; } = 95;

    // Disk thresholds (%)
    public double DiskWarningThreshold { get; set; } = 85;
    public double DiskCriticalThreshold { get; set; } = 95;

    public double ServiceSlowResponseThresholdMs { get; set; } = 500;
    public double NetworkLatencyWarningThresholdMs { get; set; } = 150;
    public double NetworkLatencyCriticalThresholdMs { get; set; } = 300;
    public double PacketLossWarningThresholdPercent { get; set; } = 2;
    public double PacketLossCriticalThresholdPercent { get; set; } = 10;

    // Ghi đè ngưỡng theo từng AgentId. Giá trị null dùng ngưỡng mặc định toàn cục.
    public Dictionary<string, AgentAlertThresholdOverride> AgentOverrides { get; set; }
        = new(StringComparer.OrdinalIgnoreCase);
    // Agent heartbeat
    public int HeartbeatIntervalSeconds { get; set; } = 5;
    public int AgentOfflineThresholdSeconds { get; set; } = 15;

    // Security alert cooldown
    public int SecurityAlertCooldownSeconds { get; set; } = 60;

}

public sealed class AgentAlertThresholdOverride
{
    public double? CpuWarningThreshold { get; set; }
    public double? CpuCriticalThreshold { get; set; }
    public double? RamWarningThreshold { get; set; }
    public double? RamCriticalThreshold { get; set; }
    public double? DiskWarningThreshold { get; set; }
    public double? DiskCriticalThreshold { get; set; }
    public double? NetworkLatencyWarningThresholdMs { get; set; }
    public double? NetworkLatencyCriticalThresholdMs { get; set; }
    public double? PacketLossWarningThresholdPercent { get; set; }
    public double? PacketLossCriticalThresholdPercent { get; set; }
    public double? ServiceSlowResponseThresholdMs { get; set; }
}
