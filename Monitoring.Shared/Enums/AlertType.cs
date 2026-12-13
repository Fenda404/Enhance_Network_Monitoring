using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Monitoring.Shared.Enums
{
    public enum AlertType
    {
        CPU,
        RAM,
        DISK,
        SERVICE,
        AGENT_OFFLINE,
        CONNECTION,
        NETWORK_LATENCY,
        PACKET_LOSS,
        SECURITY,
        SYSTEM
    }
}

