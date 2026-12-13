using System.Net.Http.Json;
using Microsoft.Extensions.Options;
using Monitoring.Server.Configuration;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Notifications;

public sealed class AlertWebhookNotifier
{
    private readonly IHttpClientFactory _factory;
    private readonly WebhookOptions _options;
    private readonly ILogger<AlertWebhookNotifier> _logger;

    public AlertWebhookNotifier(IHttpClientFactory factory,
        IOptions<WebhookOptions> options, ILogger<AlertWebhookNotifier> logger)
    {
        _factory = factory;
        _options = options.Value;
        _logger = logger;
    }

    public async Task SendAsync(AlertDto alert, CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(_options.Url, UriKind.Absolute, out var url) ||
            (url.Scheme != Uri.UriSchemeHttps && url.Scheme != Uri.UriSchemeHttp))
            return;

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = JsonContent.Create(new
                {
                    eventType = "MonitoringAlertUpdated",
                    sentAtUtc = DateTimeOffset.UtcNow,
                    alert
                })
            };
            if (!string.IsNullOrWhiteSpace(_options.BearerToken))
                request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                    "Bearer", _options.BearerToken);
            using var response = await _factory.CreateClient("AlertWebhook")
                .SendAsync(request, cancellationToken);
            if (!response.IsSuccessStatusCode)
                _logger.LogWarning("Alert webhook returned HTTP {StatusCode}.", (int)response.StatusCode);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unable to deliver alert webhook notification.");
        }
    }
}
