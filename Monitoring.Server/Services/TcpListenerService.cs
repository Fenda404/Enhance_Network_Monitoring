using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Monitoring.Server.Configuration;

namespace Monitoring.Server.Services;

public sealed class TcpListenerService : BackgroundService
{
    private readonly TcpClientHandler _clientHandler;
    private readonly RsaHybridEnvelopeService _envelopeService;
    private readonly TcpIpSecurityTracker _ipSecurityTracker;
    private readonly TcpServerOptions _options;
    private readonly IHostEnvironment _environment;
    private readonly ILogger<TcpListenerService> _logger;

    private readonly TcpListener _listener;
    private readonly SemaphoreSlim _clientSlots;
    private readonly ConcurrentDictionary<int, Task> _activeClients = new();
    private int _nextClientId;

    public TcpListenerService(
        TcpClientHandler clientHandler,
        RsaHybridEnvelopeService envelopeService,
        TcpIpSecurityTracker ipSecurityTracker,
        IOptions<TcpServerOptions> options,
        IHostEnvironment environment,
        ILogger<TcpListenerService> logger)
    {
        _clientHandler = clientHandler;
        _envelopeService = envelopeService;
        _ipSecurityTracker = ipSecurityTracker;
        _options = options.Value;
        _environment = environment;
        _logger = logger;

        if (!IPAddress.TryParse(_options.IpAddress, out IPAddress? ipAddress))
            throw new InvalidOperationException("TcpServer:IpAddress is invalid.");
        if (_options.Port is < 1 or > 65535)
            throw new InvalidOperationException("TcpServer:Port must be between 1 and 65535.");
        if (_options.MaxConcurrentClients < 1)
            throw new InvalidOperationException("TcpServer:MaxConcurrentClients must be greater than zero.");

        _listener = new TcpListener(ipAddress, _options.Port);
        _clientSlots = new SemaphoreSlim(_options.MaxConcurrentClients, _options.MaxConcurrentClients);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _envelopeService.ValidateStartupConfiguration();

        X509Certificate2? certificate = null;
        if (_options.UseTls)
        {
            if (string.IsNullOrWhiteSpace(_options.CertificatePath))
                throw new InvalidOperationException("TcpServer:UseTls is enabled but CertificatePath is missing.");

            string certPath = Path.IsPathRooted(_options.CertificatePath)
                ? Path.GetFullPath(_options.CertificatePath)
                : Path.GetFullPath(Path.Combine(_environment.ContentRootPath, _options.CertificatePath));

            if (!File.Exists(certPath))
                throw new FileNotFoundException("TLS certificate file was not found.", certPath);

            certificate = new X509Certificate2(certPath, _options.CertificatePassword);
        }

        using var clientCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);

        try
        {
            _listener.Start(_options.MaxConcurrentClients);

            _logger.LogInformation(
                "Bidirectional RSA-Hybrid TCP Server started at {IpAddress}:{Port} (TLS={UseTls}).",
                _options.IpAddress, _options.Port, _options.UseTls);

            while (!stoppingToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }

                string remoteIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "Unknown";
                if (_ipSecurityTracker.IsBlocked(remoteIp, out DateTimeOffset blockedUntilUtc))
                {
                    _logger.LogWarning(
                        "SECURITY: Rejected TCP connection from temporarily blocked IP {RemoteIp} (until {BlockedUntilUtc:O}).",
                        remoteIp, blockedUntilUtc);
                    client.Dispose();
                    continue;
                }

                if (!_clientSlots.Wait(0))
                {
                    _logger.LogWarning(
                        "Maximum TCP client limit reached. Connection from {RemoteEndpoint} rejected.",
                        client.Client.RemoteEndPoint);
                    client.Dispose();
                    continue;
                }

                int clientId = Interlocked.Increment(ref _nextClientId);
                Task clientTask = HandleClientSafelyAsync(client, certificate, clientCts.Token);
                _activeClients[clientId] = clientTask;

                _ = clientTask.ContinueWith(
                    _ =>
                    {
                        _activeClients.TryRemove(clientId, out _);
                        _clientSlots.Release();
                    },
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
        finally
        {
            _listener.Stop();
            clientCts.Cancel();

            Task[] remaining = _activeClients.Values.ToArray();
            if (remaining.Length > 0)
            {
                try
                {
                    await Task.WhenAll(remaining);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "TCP client tasks ended during shutdown.");
                }
            }

            certificate?.Dispose();
            _logger.LogInformation("Bidirectional RSA-Hybrid TCP Server stopped.");
        }
    }

    private async Task HandleClientSafelyAsync(
        TcpClient client,
        X509Certificate2? certificate,
        CancellationToken cancellationToken)
    {
        try
        {
            await _clientHandler.HandleAsync(client, certificate, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Agent TCP connection ended with an error.");
        }
        finally
        {
            client.Dispose();
        }
    }
}
