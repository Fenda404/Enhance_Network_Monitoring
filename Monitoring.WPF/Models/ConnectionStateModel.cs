using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Monitoring.WPF.Models
{


    public sealed class ConnectionStateModel
    {
        // Trạng thái kết nối hiện tại
        public bool IsConnected { get; init; }

        // Nội dung trạng thái
        public string StatusText { get; init; } = "Disconnected";

        // Thời điểm kết nối thành công gần nhất
        public DateTimeOffset? LastConnectedAt { get; init; }

        // Thông báo lỗi nếu có
        public string? ErrorMessage { get; init; }
    }

}
