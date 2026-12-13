using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Monitoring.WPF.Models
{
    public sealed class DashboardSummaryModel
    {
        // Tổng số Agent
        public int TotalAgents { get; init; }

        // Agent đang hoạt động
        public int OnlineAgents { get; init; }

        // Agent mất kết nối
        public int OfflineAgents { get; init; }

        // Tổng số cảnh báo chưa giải quyết
        public int ActiveAlerts { get; init; }

        // Cảnh báo nghiêm trọng
        public int CriticalAlerts { get; init; }

        // Cảnh báo mức Warning
        public int WarningAlerts { get; init; }

        // Cảnh báo thông tin
        public int InfoAlerts { get; init; }

        // Thời điểm cập nhật Dashboard
        public DateTimeOffset? LastUpdatedAt { get; init; }
    }
}
