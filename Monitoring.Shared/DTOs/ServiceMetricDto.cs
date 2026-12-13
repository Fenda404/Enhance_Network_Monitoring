using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Monitoring.Shared.DTOs
{
    public class ServiceMetricDto
    {
        public string Name { get; set; } = string.Empty;

        public string Host { get; set; } = string.Empty;

        public int Port { get; set; }

        public string Status { get; set; } = "DOWN";

        public double ResponseTimeMs { get; set; }
    }
}
