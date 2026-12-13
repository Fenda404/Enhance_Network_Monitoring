using System;
using System.Collections.ObjectModel;
using System.Globalization;
using Monitoring.Shared.DTOs;

namespace Monitoring.WPF.ViewModels
{
    public sealed class AgentItemViewModel : BaseViewModel
    {
        private string _hostname = string.Empty;
        private string _ipAddress = string.Empty;
        private string _operatingSystem = string.Empty;
        private string _osVersion = string.Empty;

        private double _lastCpuUsage;
        private double _lastRamUsage;
        private long _lastRamTotalBytes;
        private long _lastRamAvailableBytes;
        private double? _lastDiskUsage;
        private double _networkUploadBytesPerSecond;
        private double _networkDownloadBytesPerSecond;
        private double? _networkLatencyMs;
        private double _packetLossPercent;

        private bool _isOnline;
        private DateTimeOffset? _lastSeen;

        public string AgentId { get; }

        public string Hostname
        {
            get => _hostname;
            set => SetProperty(ref _hostname, value);
        }

        public string IpAddress
        {
            get => _ipAddress;
            set => SetProperty(ref _ipAddress, value);
        }

        public string OperatingSystem
        {
            get => _operatingSystem;
            set => SetProperty(ref _operatingSystem, value);
        }

        public string OsVersion
        {
            get => _osVersion;
            set => SetProperty(ref _osVersion, value);
        }

        public double LastCpuUsage
        {
            get => _lastCpuUsage;
            set
            {
                if (SetProperty(ref _lastCpuUsage, value))
                {
                    OnPropertyChanged(nameof(CpuStatusLabel));
                }
            }
        }

        public double LastRamUsage
        {
            get => _lastRamUsage;
            set
            {
                if (SetProperty(ref _lastRamUsage, value))
                {
                    OnPropertyChanged(nameof(RamStatusLabel));
                }
            }
        }

        public long LastRamTotalBytes
        {
            get => _lastRamTotalBytes;
            set
            {
                if (SetProperty(ref _lastRamTotalBytes, value))
                {
                    OnPropertyChanged(nameof(LastRamTotalGb));
                    OnPropertyChanged(nameof(LastRamUsedGb));
                    OnPropertyChanged(nameof(RamDetailText));
                }
            }
        }

        public long LastRamAvailableBytes
        {
            get => _lastRamAvailableBytes;
            set
            {
                if (SetProperty(ref _lastRamAvailableBytes, value))
                {
                    OnPropertyChanged(nameof(LastRamUsedGb));
                    OnPropertyChanged(nameof(RamDetailText));
                }
            }
        }

        public double? LastDiskUsage
        {
            get => _lastDiskUsage;
            set => SetProperty(ref _lastDiskUsage, value);
        }

        public double NetworkUploadBytesPerSecond
        {
            get => _networkUploadBytesPerSecond;
            set
            {
                if (SetProperty(ref _networkUploadBytesPerSecond, value))
                    OnPropertyChanged(nameof(FormattedUpload));
            }
        }
        public double NetworkDownloadBytesPerSecond
        {
            get => _networkDownloadBytesPerSecond;
            set
            {
                if (SetProperty(ref _networkDownloadBytesPerSecond, value))
                    OnPropertyChanged(nameof(FormattedDownload));
            }
        }

        public string FormattedUpload => FormatRate(NetworkUploadBytesPerSecond);
        public string FormattedDownload => FormatRate(NetworkDownloadBytesPerSecond);

        public override string ToString() => AgentId;

        private static string FormatRate(double bytesPerSec)
        {
            if (double.IsNaN(bytesPerSec) || double.IsInfinity(bytesPerSec) || bytesPerSec < 0)
                return "0 B/s";
            if (bytesPerSec >= 1024 * 1024)
                return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSec / (1024 * 1024):F1} MiB/s");
            if (bytesPerSec >= 1024)
                return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSec / 1024:F1} KiB/s");
            return string.Create(CultureInfo.InvariantCulture, $"{bytesPerSec:F0} B/s");
        }
        public double? NetworkLatencyMs
        {
            get => _networkLatencyMs;
            set => SetProperty(ref _networkLatencyMs, value);
        }
        public double PacketLossPercent
        {
            get => _packetLossPercent;
            set => SetProperty(ref _packetLossPercent, value);
        }

        public bool IsOnline
        {
            get => _isOnline;
            set => SetProperty(ref _isOnline, value);
        }

        public DateTimeOffset? LastSeen
        {
            get => _lastSeen;
            set
            {
                if (SetProperty(ref _lastSeen, value))
                {
                    OnPropertyChanged(nameof(LastSeenLocalText));
                }
            }
        }

        public double LastRamTotalGb =>
            Math.Round(LastRamTotalBytes / (1024.0 * 1024.0 * 1024.0), 2);

        public double LastRamUsedGb =>
            Math.Round(Math.Max(0, LastRamTotalBytes - LastRamAvailableBytes) / (1024.0 * 1024.0 * 1024.0), 2);

        public string RamDetailText =>
            LastRamTotalBytes > 0
                ? string.Create(CultureInfo.InvariantCulture, $"{LastRamUsedGb:F1} / {LastRamTotalGb:F1} GB")
                : "0% — 100%";

        public string CpuStatusLabel =>
            LastCpuUsage >= 95.0 ? "CPU: CRITICAL"
            : LastCpuUsage >= 90.0 ? "CPU: WARNING"
            : "CPU: OK";

        public string RamStatusLabel =>
            LastRamUsage >= 95.0 ? "RAM: CRITICAL"
            : LastRamUsage >= 90.0 ? "RAM: WARNING"
            : "RAM: OK";

        public string LastSeenLocalText =>
            LastSeen.HasValue
                ? LastSeen.Value.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture)
                : "--";

        public ObservableCollection<DiskMetricDto> Disks { get; } = new();
        public ObservableCollection<ServiceMetricDto> Services { get; } = new();
        public ObservableCollection<ProcessMetricDto> TopProcesses { get; } = new();
        public ObservableCollection<NetworkInterfaceMetricDto> NetworkInterfaces { get; } = new();

        public AgentItemViewModel(AgentStatusDto dto)
        {
            ArgumentNullException.ThrowIfNull(dto);
            AgentId = dto.AgentId;
            ApplyStatus(dto);
        }

        public void ApplyStatus(AgentStatusDto dto)
        {
            if (!string.IsNullOrWhiteSpace(dto.Hostname)) Hostname = dto.Hostname;
            if (!string.IsNullOrWhiteSpace(dto.IpAddress)) IpAddress = dto.IpAddress;
            if (!string.IsNullOrWhiteSpace(dto.OperatingSystem)) OperatingSystem = dto.OperatingSystem;
            if (!string.IsNullOrWhiteSpace(dto.OsVersion)) OsVersion = dto.OsVersion;

            LastCpuUsage = dto.LastCpuUsage;
            LastRamUsage = dto.LastRamUsage;
            LastRamTotalBytes = dto.LastRamTotalBytes;
            LastRamAvailableBytes = dto.LastRamAvailableBytes;
            LastDiskUsage = dto.LastDiskUsage;
            NetworkUploadBytesPerSecond = dto.NetworkUploadBytesPerSecond;
            NetworkDownloadBytesPerSecond = dto.NetworkDownloadBytesPerSecond;
            NetworkLatencyMs = dto.NetworkLatencyMs;
            PacketLossPercent = dto.PacketLossPercent;

            IsOnline = dto.IsOnline;
            LastSeen = dto.LastSeen;

            if (dto.Disks != null)
            {
                Disks.Clear();
                foreach (var disk in dto.Disks)
                {
                    Disks.Add(disk);
                }
            }

            if (dto.Services != null)
            {
                Services.Clear();
                foreach (var service in dto.Services) Services.Add(service);
            }
            TopProcesses.Clear();
            foreach (var process in dto.TopProcesses ?? new()) TopProcesses.Add(process);
            NetworkInterfaces.Clear();
            foreach (var item in dto.NetworkInterfaces ?? new()) NetworkInterfaces.Add(item);
        }

        public void ApplyMetric(AgentMetricDto metric)
        {
            if (!string.IsNullOrWhiteSpace(metric.Hostname)) Hostname = metric.Hostname;
            if (!string.IsNullOrWhiteSpace(metric.IpAddress)) IpAddress = metric.IpAddress;
            if (!string.IsNullOrWhiteSpace(metric.OperatingSystem)) OperatingSystem = metric.OperatingSystem;
            if (!string.IsNullOrWhiteSpace(metric.OsVersion)) OsVersion = metric.OsVersion;

            LastCpuUsage = metric.CpuUsage;
            LastRamUsage = metric.RamUsage;
            LastRamTotalBytes = metric.RamTotalBytes;
            LastRamAvailableBytes = metric.RamAvailableBytes;
            LastDiskUsage = metric.DiskUsage ?? metric.Disks?.FirstOrDefault()?.UsagePercent;
            NetworkUploadBytesPerSecond = metric.NetworkUploadBytesPerSecond;
            NetworkDownloadBytesPerSecond = metric.NetworkDownloadBytesPerSecond;
            NetworkLatencyMs = metric.NetworkLatencyMs;
            PacketLossPercent = metric.PacketLossPercent;

            IsOnline = true;
            LastSeen = DateTimeOffset.UtcNow;

            if (metric.Disks is { Count: > 0 })
            {
                Disks.Clear();
                foreach (var disk in metric.Disks)
                {
                    Disks.Add(disk);
                }
            }

            if (metric.Services is { Count: > 0 })
            {
                Services.Clear();
                foreach (var service in metric.Services) Services.Add(service);
            }
            TopProcesses.Clear();
            foreach (var process in metric.TopProcesses ?? new()) TopProcesses.Add(process);
            NetworkInterfaces.Clear();
            foreach (var item in metric.NetworkInterfaces ?? new()) NetworkInterfaces.Add(item);
        }
    }
}
