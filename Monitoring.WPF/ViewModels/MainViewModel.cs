using System;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using Microsoft.Win32;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;

using LiveChartsCore;
using LiveChartsCore.Defaults;
using LiveChartsCore.SkiaSharpView;
using LiveChartsCore.SkiaSharpView.Painting;
using Microsoft.Extensions.Logging;
using SkiaSharp;

using Monitoring.Shared.DTOs;
using Monitoring.WPF.Commands;
using Monitoring.WPF.Models;
using Monitoring.WPF.Services;

namespace Monitoring.WPF.ViewModels
{
    public sealed class MainViewModel : BaseViewModel
    {
        private const int MaxLivePoints = 500;
        private const int MaxOverviewItems = 10;

        private readonly MonitoringApiClient _apiClient;
        private readonly MonitoringHubClient _hubClient;
        private readonly ILogger<MainViewModel> _logger;

        private DashboardSummaryModel _summary = new();
        private AlertSummaryDto? _serverAlertSummary;
        private ConnectionStateModel _connectionState = new();
        private AgentItemViewModel? _selectedAgent;
        private string _activeSection = "Dashboard";
        private string _selectedSeverityFilter = "ALL";
        private bool _showResolvedAlerts;
        private string _errorMessage = string.Empty;
        private string _statusMessage = string.Empty;
        private string _pingStatusText = "Not tested yet";
        private bool _isLoading;
        private bool _isLoadingHistory;
        private CancellationTokenSource? _historyLoadCts;
        private readonly List<AgentMetricDto> _liveMetricsDuringHistoryLoad = new();
        private string _selectedHistoryRange = "1 hour";
        private string _selectedIntervalSeconds = "5";
        private string _lastCommandStatusText = "Ready — select an online Agent to send RSA-encrypted commands.";

        // Metric Summary Strip (Current / Min / Max / Avg)
        private double _cpuMin;
        private double _cpuMax;
        private double _cpuAvg;
        private double _ramMin;
        private double _ramMax;
        private double _ramAvg;

        // ==========================================
        // CHART DATA & COLLECTIONS
        // ==========================================

        public ObservableCollection<ObservablePoint> CpuValues { get; } = new();
        public ObservableCollection<ObservablePoint> RamValues { get; } = new();
        public ObservableCollection<ObservablePoint> DiskValues { get; } = new();
        public ObservableCollection<ObservablePoint> UploadValues { get; } = new();
        public ObservableCollection<ObservablePoint> DownloadValues { get; } = new();

        public ObservableCollection<ISeries> MetricSeries { get; }
        public ObservableCollection<ISeries> NetworkSeries { get; }
        public Axis[] TimeAxes { get; }
        public Axis[] PercentAxes { get; }
        public Axis[] BytesAxes { get; }

        public ObservableCollection<AgentItemViewModel> Agents { get; } = new();
        public ObservableCollection<AgentItemViewModel> OverviewAgents { get; } = new();
        public ObservableCollection<AlertDto> Alerts { get; } = new();
        public ObservableCollection<AlertDto> OverviewAlerts { get; } = new();
        public ObservableCollection<AlertDto> FilteredAlerts { get; } = new();
        public ObservableCollection<AuditLogDto> AuditLogs { get; } = new();
        public ObservableCollection<string> HistoryRangeOptions { get; } = new()
        {
            "15 minutes", "1 hour", "6 hours", "24 hours", "7 days"
        };

        // ==========================================
        // COMMANDS
        // ==========================================

        public ICommand RefreshCommand { get; }
        public ICommand NavigateCommand { get; }
        public ICommand ResolveAlertCommand { get; }
        public ICommand SetSeverityFilterCommand { get; }
        public ICommand PingCommand { get; }
        public ICommand ReconnectCommand { get; }
        public ICommand DisconnectCommand { get; }
        public ICommand ExportMetricsCommand { get; }
        public ICommand PollNowCommand { get; }
        public ICommand PingAgentCommand { get; }
        public ICommand RotateSessionCommand { get; }
        public ICommand ApplyIntervalCommand { get; }
        public ICommand RevokeAgentKeyCommand { get; }
        public ICommand DeleteAgentCommand { get; }

        public ObservableCollection<string> IntervalOptions { get; } = new()
        {
            "3", "5", "10", "15", "30", "60"
        };

        // ==========================================
        // PROPERTIES
        // ==========================================

        public DashboardSummaryModel Summary
        {
            get => _summary;
            private set => SetProperty(ref _summary, value);
        }

        public ConnectionStateModel ConnectionState
        {
            get => _connectionState;
            private set => SetProperty(ref _connectionState, value);
        }

        public AgentItemViewModel? SelectedAgent
        {
            get => _selectedAgent;
            set
            {
                if (SetProperty(ref _selectedAgent, value))
                {
                    (RevokeAgentKeyCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
                    (DeleteAgentCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged();
                    _historyLoadCts?.Cancel();
                    _ = LoadSelectedAgentHistoryAsync();
                }
            }
        }

        public string SelectedHistoryRange
        {
            get => _selectedHistoryRange;
            set
            {
                if (SetProperty(ref _selectedHistoryRange, value) && SelectedAgent != null)
                {
                    _historyLoadCts?.Cancel();
                    _ = LoadSelectedAgentHistoryAsync();
                }
            }
        }

        public string ActiveSection
        {
            get => _activeSection;
            set => SetProperty(ref _activeSection, value);
        }

        public string SelectedSeverityFilter
        {
            get => _selectedSeverityFilter;
            set
            {
                if (SetProperty(ref _selectedSeverityFilter, value))
                {
                    ApplyAlertFilter();
                }
            }
        }

        public bool ShowResolvedAlerts
        {
            get => _showResolvedAlerts;
            set
            {
                if (SetProperty(ref _showResolvedAlerts, value))
                {
                    _ = ReloadAlertsOnlyAsync();
                }
            }
        }

        public string ErrorMessage
        {
            get => _errorMessage;
            private set => SetProperty(ref _errorMessage, value);
        }

        public string StatusMessage
        {
            get => _statusMessage;
            private set => SetProperty(ref _statusMessage, value);
        }

        public string PingStatusText
        {
            get => _pingStatusText;
            private set => SetProperty(ref _pingStatusText, value);
        }

        public string SelectedIntervalSeconds
        {
            get => _selectedIntervalSeconds;
            set => SetProperty(ref _selectedIntervalSeconds, value);
        }

        public string LastCommandStatusText
        {
            get => _lastCommandStatusText;
            private set => SetProperty(ref _lastCommandStatusText, value);
        }

        public bool IsLoading
        {
            get => _isLoading;
            private set => SetProperty(ref _isLoading, value);
        }

        public bool IsLoadingHistory
        {
            get => _isLoadingHistory;
            private set => SetProperty(ref _isLoadingHistory, value);
        }

        public bool IsAdmin { get; }

        public string CurrentUserDisplay { get; }

        public double CpuMin { get => _cpuMin; private set => SetProperty(ref _cpuMin, value); }
        public double CpuMax { get => _cpuMax; private set => SetProperty(ref _cpuMax, value); }
        public double CpuAvg { get => _cpuAvg; private set => SetProperty(ref _cpuAvg, value); }

        public double RamMin { get => _ramMin; private set => SetProperty(ref _ramMin, value); }
        public double RamMax { get => _ramMax; private set => SetProperty(ref _ramMax, value); }
        public double RamAvg { get => _ramAvg; private set => SetProperty(ref _ramAvg, value); }

        // ==========================================
        // CONSTRUCTOR
        // ==========================================

        public MainViewModel(
            MonitoringApiClient apiClient,
            MonitoringHubClient hubClient,
            ILogger<MainViewModel> logger,
            AuthSessionStore? authStore = null)
        {
            _apiClient = apiClient;
            _hubClient = hubClient;
            _logger = logger;
            IsAdmin = authStore?.IsAdmin ?? true;
            CurrentUserDisplay = authStore != null && !string.IsNullOrWhiteSpace(authStore.Username)
                ? $"{authStore.Username} ({authStore.Role})"
                : "Admin";

            RefreshCommand = new AsyncRelayCommand(RefreshDashboardAsync);
            NavigateCommand = new RelayCommand(param =>
            {
                if (param is string section && !string.IsNullOrWhiteSpace(section))
                {
                    ActiveSection = section;
                }
            });
            ResolveAlertCommand = new AsyncRelayCommand(ResolveAlertAsync, canExecute: _ => IsAdmin);
            SetSeverityFilterCommand = new RelayCommand(param =>
            {
                if (param is string severity && !string.IsNullOrWhiteSpace(severity))
                {
                    SelectedSeverityFilter = severity;
                }
            });
            PingCommand = new AsyncRelayCommand(PingServerAsync);
            ReconnectCommand = new AsyncRelayCommand(ReconnectHubAsync);
            DisconnectCommand = new AsyncRelayCommand(DisconnectHubAsync);
            ExportMetricsCommand = new AsyncRelayCommand(ExportMetricsAsync);
            PollNowCommand = new AsyncRelayCommand(() => SendAgentCommandAsync("POLL_NOW"), canExecute: () => IsAdmin);
            PingAgentCommand = new AsyncRelayCommand(() => SendAgentCommandAsync("PING_AGENT"), canExecute: () => IsAdmin);
            RotateSessionCommand = new AsyncRelayCommand(() => SendAgentCommandAsync("ROTATE_SESSION"), canExecute: () => IsAdmin);
            ApplyIntervalCommand = new AsyncRelayCommand(
                () => SendAgentCommandAsync(
                    "SET_INTERVAL",
                    new System.Collections.Generic.Dictionary<string, string>
                    {
                        ["intervalSeconds"] = SelectedIntervalSeconds
                    }),
                canExecute: () => IsAdmin);
            RevokeAgentKeyCommand = new AsyncRelayCommand(
                RevokeSelectedAgentKeyAsync,
                canExecute: () => IsAdmin && SelectedAgent != null);
            DeleteAgentCommand = new AsyncRelayCommand(
                DeleteSelectedAgentAsync,
                canExecute: () => IsAdmin && SelectedAgent != null);

            // ==========================================
            // LIVECHARTS: GRADIENT AREA SPLINE SERIES
            // ==========================================

            var cpuColor  = new SKColor(16, 185, 129);  // Emerald Neon (#10B981)
            var ramColor  = new SKColor(56, 189, 248);  // Cyan Neon    (#38BDF8)
            var diskColor = new SKColor(168, 85, 247);  // Violet       (#A855F7)

            MetricSeries = new ObservableCollection<ISeries>
            {
                new LineSeries<ObservablePoint>
                {
                    Name = "CPU %",
                    Values = CpuValues,
                    LineSmoothness = 0.65,
                    GeometrySize = 5,
                    GeometryFill = new SolidColorPaint(cpuColor),
                    GeometryStroke = new SolidColorPaint(SKColors.White, 1.5f),
                    Stroke = new SolidColorPaint(cpuColor, 2.5f),
                    Fill = new LinearGradientPaint(
                        new[] { cpuColor.WithAlpha(95), cpuColor.WithAlpha(0) },
                        new SKPoint(0.5f, 0),
                        new SKPoint(0.5f, 1))
                },
                new LineSeries<ObservablePoint>
                {
                    Name = "RAM %",
                    Values = RamValues,
                    LineSmoothness = 0.65,
                    GeometrySize = 0,
                    Stroke = new SolidColorPaint(ramColor, 2.2f),
                    Fill = new LinearGradientPaint(
                        new[] { ramColor.WithAlpha(70), ramColor.WithAlpha(0) },
                        new SKPoint(0.5f, 0),
                        new SKPoint(0.5f, 1))
                },
                new LineSeries<ObservablePoint>
                {
                    Name = "Disk %",
                    Values = DiskValues,
                    LineSmoothness = 0.5,
                    GeometrySize = 0,
                    Stroke = new SolidColorPaint(diskColor, 1.8f),
                    Fill = null
                }
            };

            var uploadColor = new SKColor(245, 158, 11);
            var downloadColor = new SKColor(56, 189, 248);
            NetworkSeries = new ObservableCollection<ISeries>
            {
                new LineSeries<ObservablePoint>
                {
                    Name = "Upload B/s",
                    Values = UploadValues,
                    LineSmoothness = 0.35,
                    GeometrySize = 0,
                    Stroke = new SolidColorPaint(uploadColor, 2.2f),
                    Fill = null
                },
                new LineSeries<ObservablePoint>
                {
                    Name = "Download B/s",
                    Values = DownloadValues,
                    LineSmoothness = 0.35,
                    GeometrySize = 0,
                    Stroke = new SolidColorPaint(downloadColor, 2.2f),
                    Fill = null
                }
            };

            var labelPaint = new SolidColorPaint(new SKColor(138, 150, 168));
            var gridPaint  = new SolidColorPaint(new SKColor(38, 48, 66, 160), 1);

            TimeAxes = new[]
            {
                new Axis
                {
                    Labeler = FormatOaDateLabel,
                    LabelsPaint = labelPaint,
                    SeparatorsPaint = gridPaint,
                    TextSize = 11
                }
            };

            PercentAxes = new[]
            {
                new Axis
                {
                    MinLimit = 0,
                    MaxLimit = 100,
                    Labeler = value => $"{value:F0}%",
                    LabelsPaint = labelPaint,
                    SeparatorsPaint = gridPaint,
                    TextSize = 11
                }
            };

            BytesAxes = new[]
            {
                new Axis
                {
                    MinLimit = 0,
                    Labeler = FormatBytesPerSecond,
                    LabelsPaint = labelPaint,
                    SeparatorsPaint = gridPaint,
                    TextSize = 11
                }
            };

            ConnectionState = _hubClient.CurrentState;

            _hubClient.MetricUpdated += OnMetricUpdated;
            _hubClient.AgentStatusChanged += OnAgentStatusChanged;
            _hubClient.AlertUpdated += OnAlertUpdated;
            _hubClient.ConnectionStateChanged += OnConnectionStateChanged;
            _hubClient.CommandAckReceived += OnCommandAckReceived;
            _hubClient.AgentDeleted += OnAgentDeleted;
        }

        // ==========================================
        // INITIALIZE
        // ==========================================

        public async Task InitializeAsync()
        {
            await RefreshDashboardAsync();

            try
            {
                await _hubClient.StartAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Cannot connect to MonitoringHub.");
                ErrorMessage = "Cannot connect to SignalR Hub: " + ex.Message;
            }
        }

        // ==========================================
        // REFRESH DASHBOARD
        // ==========================================

        public async Task RefreshDashboardAsync()
        {
            if (IsLoading)
                return;

            try
            {
                IsLoading = true;
                ErrorMessage = string.Empty;

                var agentsTask = _apiClient.GetAgentsAsync();
                var alertsTask = _apiClient.GetAlertsAsync(
                    isResolved: ShowResolvedAlerts ? null : false,
                    page: 1,
                    pageSize: 150);
                var auditTask = _apiClient.GetAuditLogsAsync(100);
                var alertSummaryTask = _apiClient.GetAlertSummaryAsync();

                await Task.WhenAll(agentsTask, alertsTask, auditTask, alertSummaryTask);
                _serverAlertSummary = alertSummaryTask.Result;

                string? previousAgentId = SelectedAgent?.AgentId;

                Agents.Clear();
                foreach (var dto in agentsTask.Result)
                {
                    Agents.Add(new AgentItemViewModel(dto));
                }

                Alerts.Clear();
                foreach (var alert in alertsTask.Result.Items)
                {
                    Alerts.Add(alert);
                }

                ApplyAlertFilter();
                AuditLogs.Clear();
                foreach (var audit in auditTask.Result) AuditLogs.Add(audit);
                UpdateSummary();

                SelectedAgent = Agents.FirstOrDefault(a => a.AgentId == previousAgentId)
                                ?? Agents.FirstOrDefault(a => a.IsOnline)
                                ?? Agents.FirstOrDefault();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to refresh dashboard.");
                ErrorMessage = "Failed to load dashboard data: " + ex.Message;
            }
            finally
            {
                IsLoading = false;
            }
        }

        private async Task ReloadAlertsOnlyAsync()
        {
            try
            {
                var alertResult = await _apiClient.GetAlertsAsync(
                    isResolved: ShowResolvedAlerts ? null : false,
                    page: 1,
                    pageSize: 150);
                _serverAlertSummary = await _apiClient.GetAlertSummaryAsync();

                Alerts.Clear();
                foreach (var alert in alertResult.Items)
                {
                    Alerts.Add(alert);
                }

                ApplyAlertFilter();
                UpdateSummary();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to reload alerts.");
                ErrorMessage = "Failed to reload alerts: " + ex.Message;
            }
        }

        // ==========================================
        // LOAD METRIC HISTORY
        // ==========================================

        public async Task LoadSelectedAgentHistoryAsync()
        {
            var agent = SelectedAgent;
            if (agent == null)
            {
                _historyLoadCts?.Cancel();
                _historyLoadCts = null;
                _liveMetricsDuringHistoryLoad.Clear();
                ClearChart();
                IsLoadingHistory = false;
                return;
            }

            var cts = new CancellationTokenSource();
            _historyLoadCts = cts;
            _liveMetricsDuringHistoryLoad.Clear();
            IsLoadingHistory = true;
            string requestedAgentId = agent.AgentId;

            try
            {
                DateTimeOffset toUtc = DateTimeOffset.UtcNow;
                DateTimeOffset fromUtc = GetHistoryStart(toUtc);
                var result = await _apiClient.GetMetricHistoryAsync(
                    requestedAgentId,
                    fromUtc: fromUtc,
                    toUtc: toUtc,
                    page: 1,
                    pageSize: 500,
                    cancellationToken: cts.Token);

                if (cts.IsCancellationRequested || SelectedAgent?.AgentId != requestedAgentId)
                    return;

                ClearChart();
                var history = result.Items.OrderBy(item => item.Timestamp).ToList();
                foreach (var item in history) AddHistoryPoint(item);

                // Live events received while the HTTP request was in flight are
                // appended after the historical snapshot, avoiding lost updates.
                DateTimeOffset latest = history.Count > 0
                    ? history[^1].Timestamp
                    : DateTimeOffset.MinValue;
                foreach (var live in _liveMetricsDuringHistoryLoad
                    .Where(x => x.Timestamp > latest)
                    .OrderBy(x => x.Timestamp))
                {
                    AddLiveMetricPoint(live);
                }

                TrimChartValues(CpuValues);
                TrimChartValues(RamValues);
                TrimChartValues(DiskValues);
                TrimChartValues(UploadValues);
                TrimChartValues(DownloadValues);
                RecalculateTelemetryStats();
                _logger.LogInformation(
                    "Loaded {Count} metric records for Agent {AgentId} ({Range}).",
                    history.Count, requestedAgentId, SelectedHistoryRange);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                // A newer selection or time range superseded this request.
            }
            catch (Exception ex)
            {
                if (!cts.IsCancellationRequested)
                {
                    _logger.LogError(ex, "Failed to load metric history.");
                    ErrorMessage = "Failed to load metric history: " + ex.Message;
                }
            }
            finally
            {
                if (ReferenceEquals(_historyLoadCts, cts))
                {
                    _historyLoadCts = null;
                    IsLoadingHistory = false;
                }
                cts.Dispose();
            }
        }

        private DateTimeOffset GetHistoryStart(DateTimeOffset toUtc) => SelectedHistoryRange switch
        {
            "15 minutes" => toUtc.AddMinutes(-15),
            "6 hours" => toUtc.AddHours(-6),
            "24 hours" => toUtc.AddHours(-24),
            "7 days" => toUtc.AddDays(-7),
            _ => toUtc.AddHours(-1)
        };

        private void AddHistoryPoint(MetricHistoryDto item)
        {
            double x = item.Timestamp.ToLocalTime().DateTime.ToOADate();
            CpuValues.Add(new ObservablePoint(x, Math.Round(item.CpuUsage, 2)));
            RamValues.Add(new ObservablePoint(x, Math.Round(item.RamUsage, 2)));
            if (item.DiskUsage.HasValue)
                DiskValues.Add(new ObservablePoint(x, Math.Round(item.DiskUsage.Value, 2)));
            UploadValues.Add(new ObservablePoint(x, Math.Max(0, item.NetworkUploadBytesPerSecond)));
            DownloadValues.Add(new ObservablePoint(x, Math.Max(0, item.NetworkDownloadBytesPerSecond)));
        }

        private void AddLiveMetricPoint(AgentMetricDto metric)
        {
            double x = metric.Timestamp.ToLocalTime().DateTime.ToOADate();
            CpuValues.Add(new ObservablePoint(x, Math.Round(metric.CpuUsage, 2)));
            RamValues.Add(new ObservablePoint(x, Math.Round(metric.RamUsage, 2)));
            double? diskUsage = metric.DiskUsage ?? metric.Disks?.FirstOrDefault()?.UsagePercent;
            if (diskUsage.HasValue)
                DiskValues.Add(new ObservablePoint(x, Math.Round(diskUsage.Value, 2)));
            UploadValues.Add(new ObservablePoint(x, Math.Max(0, metric.NetworkUploadBytesPerSecond)));
            DownloadValues.Add(new ObservablePoint(x, Math.Max(0, metric.NetworkDownloadBytesPerSecond)));
        }

        private async Task ExportMetricsAsync()
        {
            if (SelectedAgent == null)
            {
                ErrorMessage = "Select an Agent before exporting telemetry.";
                return;
            }

            try
            {
                var dialog = new SaveFileDialog
                {
                    Title = "Export metric history",
                    Filter = "CSV file (*.csv)|*.csv",
                    FileName = $"{SelectedAgent.AgentId}_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
                };
                if (dialog.ShowDialog() != true) return;

                DateTimeOffset toUtc = DateTimeOffset.UtcNow;
                DateTimeOffset fromUtc = GetHistoryStart(toUtc);
                var exportRows = new List<MetricHistoryDto>();
                int page = 1;
                const int pageSize = 500;
                const int maxExportRows = 20000;
                PagedResultDto<MetricHistoryDto> pageResult;
                do
                {
                    pageResult = await _apiClient.GetMetricHistoryAsync(
                        SelectedAgent.AgentId, fromUtc, toUtc, page, pageSize);
                    exportRows.AddRange(pageResult.Items);
                    page++;
                }
                while (pageResult.Items.Count == pageSize &&
                       exportRows.Count < pageResult.TotalCount &&
                       exportRows.Count < maxExportRows);

                var csv = new StringBuilder();
                csv.AppendLine("TimestampUtc,AgentId,CpuUsagePercent,RamUsagePercent,DiskUsagePercent,UploadBytesPerSecond,DownloadBytesPerSecond,NetworkLatencyMs,PacketLossPercent");
                foreach (var item in exportRows.OrderBy(x => x.Timestamp))
                {
                    csv.AppendLine(string.Join(",", new[]
                    {
                        Csv(item.Timestamp.ToUniversalTime().ToString("O")),
                        Csv(item.AgentId),
                        item.CpuUsage.ToString("F2", System.Globalization.CultureInfo.InvariantCulture),
                        item.RamUsage.ToString("F2", System.Globalization.CultureInfo.InvariantCulture),
                        item.DiskUsage?.ToString("F2", System.Globalization.CultureInfo.InvariantCulture) ?? "",
                        item.NetworkUploadBytesPerSecond.ToString("F2", System.Globalization.CultureInfo.InvariantCulture),
                        item.NetworkDownloadBytesPerSecond.ToString("F2", System.Globalization.CultureInfo.InvariantCulture),
                        item.NetworkLatencyMs?.ToString("F2", System.Globalization.CultureInfo.InvariantCulture) ?? "",
                        item.PacketLossPercent.ToString("F2", System.Globalization.CultureInfo.InvariantCulture)
                    }));
                }
                await File.WriteAllTextAsync(dialog.FileName, csv.ToString(), new UTF8Encoding(true));
                string capNote = exportRows.Count >= maxExportRows && exportRows.Count < pageResult.TotalCount
                    ? $" (limited to {maxExportRows:N0} rows)"
                    : string.Empty;
                ErrorMessage = string.Empty;
                StatusMessage = $"Exported {exportRows.Count:N0} metric rows to CSV{capNote}.";
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to export metrics.");
                StatusMessage = string.Empty;
                ErrorMessage = "Export failed: " + ex.Message;
            }
        }

        private static string Csv(string value) => EscapeCsvCell(value);

        public static string EscapeCsvCell(string? value) =>
            Monitoring.Shared.CsvSanitizer.EscapeCell(value);

        // ==========================================
        // RESOLVE ALERT & CONNECTION DIAGNOSTICS
        // ==========================================

        private async Task ResolveAlertAsync(object? parameter)
        {
            if (parameter is not AlertDto alert || alert.IsResolved)
                return;

            try
            {
                var updated = await _apiClient.ResolveAlertAsync(alert.Id);
                if (updated != null)
                {
                    OnAlertUpdated(updated);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to resolve alert #{AlertId}.", alert.Id);
                ErrorMessage = $"Failed to resolve alert #{alert.Id}: {ex.Message}";
            }
        }

        private async Task PingServerAsync()
        {
            try
            {
                ErrorMessage = string.Empty;
                var sw = Stopwatch.StartNew();
                DateTimeOffset serverUtc = await _hubClient.PingAsync();
                sw.Stop();

                PingStatusText =
                    $"OK — RTT {sw.ElapsedMilliseconds} ms (Server Local: {serverUtc.ToLocalTime():HH:mm:ss})";
            }
            catch (Exception ex)
            {
                PingStatusText = "Ping failed: " + ex.Message;
                ErrorMessage = "Ping failed: " + ex.Message;
            }
        }

        private async Task ReconnectHubAsync()
        {
            try
            {
                ErrorMessage = string.Empty;
                if (_hubClient.IsConnected)
                {
                    await _hubClient.StopAsync();
                }

                await _hubClient.StartAsync();
                await RefreshDashboardAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to reconnect SignalR.");
                ErrorMessage = "Reconnect failed: " + ex.Message;
            }
        }

        private async Task DisconnectHubAsync()
        {
            try
            {
                await _hubClient.StopAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to disconnect SignalR.");
                ErrorMessage = "Disconnect failed: " + ex.Message;
            }
        }

        private async Task SendAgentCommandAsync(
            string commandType,
            System.Collections.Generic.Dictionary<string, string>? parameters = null)
        {
            if (SelectedAgent == null)
            {
                LastCommandStatusText = "Select an Agent before sending a command.";
                return;
            }

            string agentId = SelectedAgent.AgentId;
            try
            {
                ErrorMessage = string.Empty;
                LastCommandStatusText = $"Encrypting & sending {commandType} to {agentId}...";

                var ack = await _apiClient.SendAgentCommandAsync(
                    agentId,
                    new SendAgentCommandRequestDto
                    {
                        CommandType = commandType,
                        Parameters = parameters ?? new System.Collections.Generic.Dictionary<string, string>()
                    });

                LastCommandStatusText =
                    $"[{ack.ExecutedAtUtc.ToLocalTime():HH:mm:ss}] {ack.AgentId} | {ack.CommandType} => {ack.Status}: {ack.Message}";

                _ = RefreshAuditLogsAsync();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to send command {CommandType} to Agent {AgentId}.", commandType, agentId);
                LastCommandStatusText = $"Command {commandType} failed: {ex.Message}";
                ErrorMessage = $"Command {commandType} failed: {ex.Message}";
            }
        }

        private async Task RevokeSelectedAgentKeyAsync()
        {
            if (SelectedAgent == null)
            {
                LastCommandStatusText = "Select an Agent before revoking its RSA key.";
                return;
            }

            string agentId = SelectedAgent.AgentId;

            MessageBoxResult confirm = MessageBox.Show(
                $"Thu hồi khóa RSA của Agent '{agentId}'?\n\n" +
                "- Server sẽ xóa khóa công khai đã đăng ký và ngắt ngay kết nối TCP hiện tại.\n" +
                "- Agent chỉ có thể kết nối lại sau khi đăng ký khóa mới (Auto-Enrollment).",
                "Confirm Key Revocation",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (confirm != MessageBoxResult.Yes)
                return;

            try
            {
                ErrorMessage = string.Empty;
                LastCommandStatusText = $"Revoking RSA key for {agentId}...";

                RevokeAgentKeyResultDto result = await _apiClient.RevokeAgentKeyAsync(agentId);

                if (result.DisconnectedActiveSession && SelectedAgent?.AgentId == agentId)
                {
                    SelectedAgent.IsOnline = false;
                    UpdateSummary();
                }

                LastCommandStatusText =
                    $"[{DateTime.Now:HH:mm:ss}] {result.AgentId} | KEY REVOKED: {result.Message}";

                _ = RefreshAuditLogsAsync();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to revoke RSA key for Agent {AgentId}.", agentId);
                LastCommandStatusText = $"Revoke key failed for {agentId}: {ex.Message}";
                ErrorMessage = $"Revoke key failed for {agentId}: {ex.Message}";
            }
        }

        private async Task DeleteSelectedAgentAsync()
        {
            if (SelectedAgent == null)
            {
                LastCommandStatusText = "Select an Agent before deleting.";
                return;
            }

            AgentItemViewModel target = SelectedAgent;
            string agentId = target.AgentId;

            MessageBoxResult confirm = MessageBox.Show(
                $"Xóa vĩnh viễn máy chủ '{agentId}' khỏi hệ thống?\n\n" +
                "- Toàn bộ lịch sử metric, cảnh báo và khóa RSA của Agent này sẽ bị xóa.\n" +
                "- Thao tác này không thể hoàn tác.",
                "Confirm Delete Agent",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (confirm != MessageBoxResult.Yes)
                return;

            try
            {
                ErrorMessage = string.Empty;
                LastCommandStatusText = $"Deleting Agent {agentId}...";

                await _apiClient.DeleteAgentAsync(agentId);

                Agents.Remove(target);
                if (ReferenceEquals(SelectedAgent, target))
                {
                    SelectedAgent = Agents.FirstOrDefault(a => a.IsOnline) ?? Agents.FirstOrDefault();
                }

                await ReloadAlertsOnlyAsync();
                UpdateSummary();
                _ = RefreshAuditLogsAsync();

                LastCommandStatusText =
                    $"[{DateTime.Now:HH:mm:ss}] {agentId} | DELETED: Removed from database and fleet.";
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to delete Agent {AgentId}.", agentId);
                LastCommandStatusText = $"Delete failed for {agentId}: {ex.Message}";
                ErrorMessage = $"Delete failed for {agentId}: {ex.Message}";
            }
        }

        private void OnCommandAckReceived(AgentCommandAckDto ack)
        {
            LastCommandStatusText =
                $"[{ack.ExecutedAtUtc.ToLocalTime():HH:mm:ss}] ACK from {ack.AgentId} | {ack.CommandType} => {ack.Status}: {ack.Message}";
            _ = RefreshAuditLogsAsync();
        }

        // ==========================================
        // REALTIME SIGNALR EVENTS
        // ==========================================

        private void OnMetricUpdated(AgentMetricDto metric)
        {
            var agent = Agents.FirstOrDefault(a => a.AgentId == metric.AgentId);
            if (agent == null)
            {
                agent = new AgentItemViewModel(new AgentStatusDto
                {
                    AgentId = metric.AgentId,
                    Hostname = metric.Hostname,
                    IpAddress = metric.IpAddress,
                    OperatingSystem = metric.OperatingSystem,
                    OsVersion = metric.OsVersion,
                    LastCpuUsage = metric.CpuUsage,
                    LastRamUsage = metric.RamUsage,
                    LastRamTotalBytes = metric.RamTotalBytes,
                    LastRamAvailableBytes = metric.RamAvailableBytes,
                    LastDiskUsage = metric.DiskUsage ?? metric.Disks?.FirstOrDefault()?.UsagePercent,
                    NetworkUploadBytesPerSecond = metric.NetworkUploadBytesPerSecond,
                    NetworkDownloadBytesPerSecond = metric.NetworkDownloadBytesPerSecond,
                    NetworkLatencyMs = metric.NetworkLatencyMs,
                    PacketLossPercent = metric.PacketLossPercent,
                    TopProcesses = metric.TopProcesses ?? new(),
                    NetworkInterfaces = metric.NetworkInterfaces ?? new(),
                    IsOnline = true,
                    LastSeen = DateTimeOffset.UtcNow,
                    Disks = metric.Disks ?? new(),
                    Services = metric.Services ?? new()
                });

                Agents.Add(agent);
                SelectedAgent ??= agent;
            }
            else
            {
                agent.ApplyMetric(metric);
            }

            if (SelectedAgent?.AgentId == metric.AgentId)
            {
                if (IsLoadingHistory)
                {
                    _liveMetricsDuringHistoryLoad.Add(metric);
                }
                else
                {
                    AddLiveMetricPoint(metric);
                    TrimChartValues(CpuValues);
                    TrimChartValues(RamValues);
                    TrimChartValues(DiskValues);
                    TrimChartValues(UploadValues);
                    TrimChartValues(DownloadValues);
                    RecalculateTelemetryStats();
                }
            }

            UpdateSummary();
        }

        private void OnAgentStatusChanged(AgentStatusDto agentStatus)
        {
            var existing = Agents.FirstOrDefault(a => a.AgentId == agentStatus.AgentId);
            if (existing != null)
            {
                existing.ApplyStatus(agentStatus);
                UpdateSummary();
            }
            else
            {
                Agents.Add(new AgentItemViewModel(agentStatus));
                SelectedAgent ??= Agents.FirstOrDefault();
                UpdateSummary();
            }
        }

        private void OnAlertUpdated(AlertDto alert)
        {
            int index = -1;
            for (int i = 0; i < Alerts.Count; i++)
            {
                if (Alerts[i].Id == alert.Id)
                {
                    index = i;
                    break;
                }
            }

            if (alert.IsResolved && !ShowResolvedAlerts)
            {
                if (index >= 0)
                {
                    Alerts.RemoveAt(index);
                }
            }
            else if (index >= 0)
            {
                Alerts[index] = alert;
            }
            else
            {
                Alerts.Insert(0, alert);
                while (Alerts.Count > 200)
                {
                    Alerts.RemoveAt(Alerts.Count - 1);
                }
            }

            ApplyAlertFilter();
            UpdateSummary();
            _ = RefreshAlertSummaryAsync();
            _ = RefreshAuditLogsAsync();
        }

        private async Task RefreshAuditLogsAsync()
        {
            try
            {
                var rows = await _apiClient.GetAuditLogsAsync(100);
                AuditLogs.Clear();
                foreach (var row in rows) AuditLogs.Add(row);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Unable to refresh audit log after alert update.");
            }
        }

        private async Task RefreshAlertSummaryAsync()
        {
            try
            {
                _serverAlertSummary = await _apiClient.GetAlertSummaryAsync();
                UpdateSummary();
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Unable to refresh alert summary after SignalR update.");
            }
        }

        private void OnConnectionStateChanged(ConnectionStateModel state)
        {
            ConnectionState = state;
            if (!string.IsNullOrWhiteSpace(state.ErrorMessage))
            {
                ErrorMessage = state.ErrorMessage;
            }
        }

        // ==========================================
        // HELPERS
        // ==========================================

        private void ApplyAlertFilter()
        {
            FilteredAlerts.Clear();

            foreach (var alert in Alerts)
            {
                if (!ShowResolvedAlerts && alert.IsResolved)
                    continue;

                if (!string.Equals(SelectedSeverityFilter, "ALL", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(alert.Severity, SelectedSeverityFilter, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                FilteredAlerts.Add(alert);
            }
        }

        private void RecalculateTelemetryStats()
        {
            var cpuList = CpuValues.Where(p => p.Y.HasValue).Select(p => p.Y!.Value).ToList();
            if (cpuList.Count > 0)
            {
                CpuMin = cpuList.Min();
                CpuMax = cpuList.Max();
                CpuAvg = cpuList.Average();
            }
            else
            {
                CpuMin = CpuMax = CpuAvg = 0;
            }

            var ramList = RamValues.Where(p => p.Y.HasValue).Select(p => p.Y!.Value).ToList();
            if (ramList.Count > 0)
            {
                RamMin = ramList.Min();
                RamMax = ramList.Max();
                RamAvg = ramList.Average();
            }
            else
            {
                RamMin = RamMax = RamAvg = 0;
            }
        }

        private void UpdateSummary()
        {
            int totalAgents = Agents.Count;
            int onlineAgents = Agents.Count(a => a.IsOnline);
            int offlineAgents = totalAgents - onlineAgents;

            var activeAlerts = Alerts.Where(a => !a.IsResolved).ToList();

            Summary = new DashboardSummaryModel
            {
                TotalAgents = totalAgents,
                OnlineAgents = onlineAgents,
                OfflineAgents = offlineAgents,
                ActiveAlerts = _serverAlertSummary?.TotalActive ?? activeAlerts.Count,
                CriticalAlerts = _serverAlertSummary?.Critical ?? activeAlerts.Count(a => string.Equals(a.Severity, "CRITICAL", StringComparison.OrdinalIgnoreCase)),
                WarningAlerts = _serverAlertSummary?.Warning ?? activeAlerts.Count(a => string.Equals(a.Severity, "WARNING", StringComparison.OrdinalIgnoreCase)),
                InfoAlerts = _serverAlertSummary?.Info ?? activeAlerts.Count(a => string.Equals(a.Severity, "INFO", StringComparison.OrdinalIgnoreCase)),
                LastUpdatedAt = DateTimeOffset.Now
            };

            SyncOverviewCollections();
        }

        private void SyncOverviewCollections()
        {
            var topAgents = Agents
                .OrderByDescending(a => a.IsOnline)
                .ThenBy(a => a.AgentId, StringComparer.OrdinalIgnoreCase)
                .Take(MaxOverviewItems)
                .ToList();

            if (!OverviewAgents.SequenceEqual(topAgents))
            {
                OverviewAgents.Clear();
                foreach (var agent in topAgents)
                    OverviewAgents.Add(agent);
            }

            var topAlerts = Alerts
                .OrderBy(a => a.IsResolved)
                .ThenByDescending(a => a.CreatedAt)
                .ThenByDescending(a => a.Id)
                .Take(MaxOverviewItems)
                .ToList();

            if (!OverviewAlerts.SequenceEqual(topAlerts))
            {
                OverviewAlerts.Clear();
                foreach (var alert in topAlerts)
                    OverviewAlerts.Add(alert);
            }
        }

        private static string FormatBytesPerSecond(double value)
        {
            if (double.IsNaN(value) || double.IsInfinity(value) || value < 0) return string.Empty;
            if (value >= 1024 * 1024) return $"{value / (1024 * 1024):F1} MiB/s";
            if (value >= 1024) return $"{value / 1024:F1} KiB/s";
            return $"{value:F0} B/s";
        }

        private static string FormatOaDateLabel(double value)
        {
            // Guard against LiveCharts temporary placeholder ticks when chart is empty.
            if (double.IsNaN(value) || double.IsInfinity(value) || value < 36526.0 || value > 2958465.0)
            {
                return string.Empty;
            }

            try
            {
                return DateTime.FromOADate(value).ToString("HH:mm:ss");
            }
            catch
            {
                return string.Empty;
            }
        }

        private static void TrimChartValues(ObservableCollection<ObservablePoint> values)
        {
            while (values.Count > MaxLivePoints)
            {
                values.RemoveAt(0);
            }
        }

        private void ClearChart()
        {
            CpuValues.Clear();
            RamValues.Clear();
            DiskValues.Clear();
            UploadValues.Clear();
            DownloadValues.Clear();
            RecalculateTelemetryStats();
        }

        // ==========================================
        // CLEANUP
        // ==========================================

        public void Cleanup()
        {
            _historyLoadCts?.Cancel();
            _hubClient.MetricUpdated -= OnMetricUpdated;
            _hubClient.AgentStatusChanged -= OnAgentStatusChanged;
            _hubClient.AlertUpdated -= OnAlertUpdated;
            _hubClient.ConnectionStateChanged -= OnConnectionStateChanged;
            _hubClient.CommandAckReceived -= OnCommandAckReceived;
            _hubClient.AgentDeleted -= OnAgentDeleted;
        }

        private void OnAgentDeleted(string agentId)
        {
            if (string.IsNullOrWhiteSpace(agentId))
                return;

            var existing = Agents.FirstOrDefault(
                a => string.Equals(a.AgentId, agentId, StringComparison.OrdinalIgnoreCase));

            if (existing != null)
            {
                Agents.Remove(existing);
                if (ReferenceEquals(SelectedAgent, existing))
                    SelectedAgent = Agents.FirstOrDefault();
            }

            for (int i = Alerts.Count - 1; i >= 0; i--)
            {
                if (string.Equals(Alerts[i].AgentId, agentId, StringComparison.OrdinalIgnoreCase))
                    Alerts.RemoveAt(i);
            }

            UpdateSummary();
        }
    }
}
