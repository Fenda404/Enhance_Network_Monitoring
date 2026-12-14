# Monitoring.Web — Host-Anywhere Web Dashboard

Standalone web dashboard separated from `Monitoring.WPF` with full feature parity:
- **5 Views**: Performance Overview (Gauges + Chart.js Telemetry & Network), Nodes & Services (Commands, Fleet, Disks/Services/Processes/NetIf), Alerts & Security (Filters + Resolve), Connection & Health (SignalR Ping/Reconnect/Disconnect), Audit Log.
- **2 Transport Modes**:
  1. **Same-Origin Relay (`/relay/*`)**: Run `dotnet run --project Monitoring.Web --urls http://0.0.0.0:5173` on any host/IP/port and connect to any `Monitoring.Server` without CORS or self-signed cert blocks.
  2. **Direct CORS Static Hosting**: Host `wwwroot/` directly on Nginx, IIS, Cloudflare Pages, Docker, or `python -m http.server 5173 --directory wwwroot`.
