using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Monitoring.Shared.DTOs;
using Monitoring.WPF.Models;
using Microsoft.Extensions.Logging;
using Microsoft.AspNetCore.SignalR.Client;

namespace Monitoring.WPF.Services
{
    public sealed class MonitoringHubClient : IAsyncDisposable
    {
        private readonly HubConnection _connection;
        private readonly ILogger<MonitoringHubClient> _logger;
        private readonly Func<string> _tokenProvider;
        private readonly SynchronizationContext? _uiContext;

        private readonly SemaphoreSlim _lifecycleLock = new(1, 1);

        private DateTimeOffset? _lastConnectedAt;
        private ConnectionStateModel _currentState = new()
        {
            IsConnected = false,
            StatusText = "Disconnected"
        };

        private bool _disposed;

        // =====================================================
        // EVENTS
        // =====================================================

        public event Action<AgentMetricDto>? MetricUpdated;

        public event Action<AgentStatusDto>? AgentStatusChanged;

        public event Action<AlertDto>? AlertUpdated;

        public event Action<AgentCommandAckDto>? CommandAckReceived;

        public event Action<string>? AgentDeleted;

        public event Action<ConnectionStateModel>? ConnectionStateChanged;

        // =====================================================
        // PROPERTIES
        // =====================================================

        public bool IsConnected =>
            _connection.State == HubConnectionState.Connected;

        public ConnectionStateModel CurrentState => _currentState;

        public HubConnectionState State => _connection.State;

        // =====================================================
        // CONSTRUCTOR
        // =====================================================

        public MonitoringHubClient(
            Uri hubUri,
            Func<string> tokenProvider,
            ILogger<MonitoringHubClient> logger)
        {
            ArgumentNullException.ThrowIfNull(hubUri);
            ArgumentNullException.ThrowIfNull(tokenProvider);
            ArgumentNullException.ThrowIfNull(logger);

            if (!hubUri.IsAbsoluteUri ||
                (hubUri.Scheme != Uri.UriSchemeHttp &&
                 hubUri.Scheme != Uri.UriSchemeHttps))
            {
                throw new ArgumentException(
                    "Hub URL must be an absolute HTTP or HTTPS URL.",
                    nameof(hubUri));
            }

            _logger = logger;
            _tokenProvider = tokenProvider;

            // Lưu SynchronizationContext của giao diện WPF.
            // Các sự kiện SignalR sẽ được chuyển về UI thread
            // khi nhận dữ liệu.
            _uiContext = SynchronizationContext.Current;

            _connection = new HubConnectionBuilder()
                .WithUrl(hubUri, options =>
                {
                    string token = _tokenProvider();
                    if (!string.IsNullOrWhiteSpace(token))
                        options.Headers["Authorization"] = $"Bearer {token}";
                })
                .WithAutomaticReconnect(
                    new[]
                    {
                    TimeSpan.Zero,
                    TimeSpan.FromSeconds(2),
                    TimeSpan.FromSeconds(5),
                    TimeSpan.FromSeconds(10)
                    })
                .Build();

            RegisterEventHandlers();

            RegisterConnectionHandlers();
        }

        // =====================================================
        // REGISTER SIGNALR EVENTS
        // =====================================================

        private void RegisterEventHandlers()
        {
            // ---------------------------------------------
            // METRIC UPDATED
            // ---------------------------------------------

            _connection.On<AgentMetricDto>(
                "MetricUpdated",
                metric =>
                {
                    DispatchToUi(() =>
                    {
                        MetricUpdated?.Invoke(metric);
                    });
                });

            // ---------------------------------------------
            // AGENT STATUS CHANGED
            // ---------------------------------------------

            _connection.On<AgentStatusDto>(
                "AgentStatusChanged",
                agentStatus =>
                {
                    DispatchToUi(() =>
                    {
                        AgentStatusChanged?.Invoke(agentStatus);
                    });
                });

            // ---------------------------------------------
            // ALERT UPDATED
            // ---------------------------------------------

            _connection.On<AlertDto>(
                "AlertUpdated",
                alert =>
                {
                    DispatchToUi(() =>
                    {
                        AlertUpdated?.Invoke(alert);
                    });
                });

            // ---------------------------------------------
            // COMMAND ACK RECEIVED (2-WAY SERVER -> AGENT)
            // ---------------------------------------------

            _connection.On<AgentCommandAckDto>(
                "CommandAckReceived",
                ack =>
                {
                    DispatchToUi(() =>
                    {
                        CommandAckReceived?.Invoke(ack);
                    });
                });

            _connection.On<string>(
                "AgentDeleted",
                agentId =>
                {
                    DispatchToUi(() =>
                    {
                        AgentDeleted?.Invoke(agentId);
                    });
                });
        }

        // =====================================================
        // REGISTER CONNECTION EVENTS
        // =====================================================

        private void RegisterConnectionHandlers()
        {
            // ---------------------------------------------
            // RECONNECTING
            // ---------------------------------------------

            _connection.Reconnecting += error =>
            {
                _logger.LogWarning(
                    error,
                    "SignalR connection lost. Reconnecting...");

                UpdateConnectionState(
                    "Reconnecting",
                    false,
                    error?.Message);

                return Task.CompletedTask;
            };

            // ---------------------------------------------
            // RECONNECTED
            // ---------------------------------------------

            _connection.Reconnected += connectionId =>
            {
                _lastConnectedAt = DateTimeOffset.UtcNow;

                _logger.LogInformation(
                    "SignalR reconnected. ConnectionId: {ConnectionId}",
                    connectionId);

                UpdateConnectionState(
                    "Connected",
                    true);

                return Task.CompletedTask;
            };

            // ---------------------------------------------
            // CLOSED
            // ---------------------------------------------

            _connection.Closed += error =>
            {
                _logger.LogWarning(
                    error,
                    "SignalR connection closed.");

                UpdateConnectionState(
                    "Disconnected",
                    false,
                    error?.Message);

                return Task.CompletedTask;
            };
        }

        // =====================================================
        // START CONNECTION
        // =====================================================

        public async Task StartAsync(
            CancellationToken cancellationToken = default)
        {
            await _lifecycleLock.WaitAsync(cancellationToken);

            try
            {
                ThrowIfDisposed();

                if (_connection.State == HubConnectionState.Connected)
                    return;

                if (_connection.State != HubConnectionState.Disconnected)
                {
                    throw new InvalidOperationException(
                        $"Cannot start SignalR while connection state is " +
                        $"{_connection.State}.");
                }

                UpdateConnectionState(
                    "Connecting",
                    false);

                _logger.LogInformation(
                     "Connecting to MonitoringHub. Current state: {State}",
                     _connection.State);

                try
                {
                    await _connection.StartAsync(cancellationToken);

                    _lastConnectedAt = DateTimeOffset.UtcNow;

                    UpdateConnectionState(
                        "Connected",
                        true);

                    _logger.LogInformation(
                        "Connected to MonitoringHub successfully.");
                }
                catch (OperationCanceledException)
                    when (cancellationToken.IsCancellationRequested)
                {
                    UpdateConnectionState(
                        "Disconnected",
                        false);

                    throw;
                }
                catch (Exception ex)
                {
                    UpdateConnectionState(
                        "Connection Failed",
                        false,
                        ex.Message);

                    _logger.LogError(
                        ex,
                        "Failed to connect to MonitoringHub.");

                    throw;
                }
            }
            finally
            {
                _lifecycleLock.Release();
            }
        }

        // =====================================================
        // STOP CONNECTION
        // =====================================================

        public async Task StopAsync(
            CancellationToken cancellationToken = default)
        {
            await _lifecycleLock.WaitAsync(cancellationToken);

            try
            {
                ThrowIfDisposed();

                if (_connection.State ==
                    HubConnectionState.Disconnected)
                {
                    UpdateConnectionState(
                        "Disconnected",
                        false);

                    return;
                }

                await _connection.StopAsync(cancellationToken);

                UpdateConnectionState(
                    "Disconnected",
                    false);

                _logger.LogInformation(
                    "Disconnected from MonitoringHub.");
            }
            finally
            {
                _lifecycleLock.Release();
            }
        }

        // =====================================================
        // PING MONITORING SERVER
        // =====================================================

        public async Task<DateTimeOffset> PingAsync(
            CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();

            if (!IsConnected)
            {
                throw new InvalidOperationException(
                    "Cannot ping Server because SignalR is disconnected.");
            }

            try
            {
                DateTimeOffset serverTime =
                    await _connection.InvokeAsync<DateTimeOffset>(
                        "Ping",
                        cancellationToken);

                _logger.LogDebug(
                    "Monitoring Server Ping successful. Server UTC: {ServerTime}",
                    serverTime);

                return serverTime;
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    ex,
                    "Failed to ping Monitoring Server.");

                throw;
            }
        }

        // =====================================================
        // UPDATE CONNECTION STATE
        // =====================================================

        private void UpdateConnectionState(
            string statusText,
            bool isConnected,
            string? errorMessage = null)
        {
            var newState = new ConnectionStateModel
            {
                IsConnected = isConnected,
                StatusText = statusText,
                LastConnectedAt = _lastConnectedAt,
                ErrorMessage = errorMessage
            };

            _currentState = newState;

            DispatchToUi(() =>
            {
                ConnectionStateChanged?.Invoke(newState);
            });
        }

        // =====================================================
        // DISPATCH EVENT TO WPF UI THREAD
        // =====================================================

        private void DispatchToUi(Action action)
        {
            void InvokeSafely()
            {
                try
                {
                    action();
                }
                catch (Exception ex)
                {
                    _logger.LogError(
                        ex,
                        "An error occurred while handling a SignalR client event.");
                }
            }

            if (_uiContext == null ||
                SynchronizationContext.Current == _uiContext)
            {
                InvokeSafely();
                return;
            }

            _uiContext.Post(
                _ => InvokeSafely(),
                null);
        }

        // =====================================================
        // DISPOSE CHECK
        // =====================================================

        private void ThrowIfDisposed()
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(
                    nameof(MonitoringHubClient));
            }
        }

        // =====================================================
        // DISPOSE
        // =====================================================

        public async ValueTask DisposeAsync()
        {
            await _lifecycleLock.WaitAsync();

            try
            {
                if (_disposed)
                    return;

                _disposed = true;

                await _connection.DisposeAsync();

                _logger.LogInformation(
                    "MonitoringHubClient disposed.");
            }
            finally
            {
                _lifecycleLock.Release();
                _lifecycleLock.Dispose();
            }
        }
    }
}
