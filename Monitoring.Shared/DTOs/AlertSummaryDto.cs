namespace Monitoring.Shared.DTOs;

public sealed class AlertSummaryDto
{
    public int TotalActive { get; set; }
    public int Critical { get; set; }
    public int Warning { get; set; }
    public int Info { get; set; }
}
