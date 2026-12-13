using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Monitoring.WPF.Models
{

    public sealed class ChartDataPoint
    {
        // Thời điểm ghi nhận dữ liệu
        public DateTimeOffset Timestamp { get; init; }

        // Giá trị tài nguyên
        public double Value { get; init; }

        // Nhãn tùy chọn
        public string? Label { get; init; }
    }
}

