using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using Monitoring.Shared.DTOs;
using System.Net.Http.Json;

namespace Monitoring.WPF.Services
{
    public sealed class MonitoringApiClient
    {
        private readonly HttpClient _httpClient;
        private readonly MonitoringEndpointContext _endpointContext;

        public MonitoringApiClient(HttpClient httpClient, MonitoringEndpointContext endpointContext)
        {
            ArgumentNullException.ThrowIfNull(httpClient);
            ArgumentNullException.ThrowIfNull(endpointContext);

            _httpClient = httpClient;
            _endpointContext = endpointContext;
        }

        private Uri ResolveUri(string relativePath) => _endpointContext.BuildUri(relativePath);

        public void SetBearerToken(string token)
        {
            _httpClient.DefaultRequestHeaders.Authorization =
                string.IsNullOrWhiteSpace(token)
                    ? null
                    : new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        }

        public async Task<LoginResponseDto> LoginAsync(
            string username,
            string password,
            CancellationToken cancellationToken = default)
        {
            var payload = new LoginRequestDto
            {
                Username = username,
                Password = password
            };

            using var response = await _httpClient.PostAsJsonAsync(
                ResolveUri("api/auth/login"),
                payload,
                cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                string body = await response.Content.ReadAsStringAsync(cancellationToken);
                throw new HttpRequestException(
                    string.IsNullOrWhiteSpace(body)
                        ? $"Login failed ({(int)response.StatusCode})."
                        : $"Login failed ({(int)response.StatusCode}): {body}");
            }

            var result = await response.Content.ReadFromJsonAsync<LoginResponseDto>(
                cancellationToken: cancellationToken);

            if (result == null || string.IsNullOrWhiteSpace(result.Token))
                throw new InvalidOperationException("Server returned an empty login token.");

            SetBearerToken(result.Token);
            return result;
        }

        // =====================================================
        // AGENTS API
        // =====================================================

        // GET: api/agents
        // GET: api/agents?onlineOnly=true

        public async Task<List<AgentStatusDto>> GetAgentsAsync(
            bool onlineOnly = false,
            CancellationToken cancellationToken = default)
        {
            string requestUri =
                $"api/agents?onlineOnly={onlineOnly.ToString().ToLowerInvariant()}";

            return await GetRequiredAsync<List<AgentStatusDto>>(
                requestUri,
                cancellationToken);
        }

        // GET: api/agents/{agentId}

        public Task<AgentStatusDto?> GetAgentByIdAsync(
            string agentId,
            CancellationToken cancellationToken = default)
        {
            ValidateAgentId(agentId);

            string requestUri =
                $"api/agents/{Uri.EscapeDataString(agentId.Trim())}";

            return GetOptionalAsync<AgentStatusDto>(
                requestUri,
                cancellationToken);
        }

        // POST: api/agents/{agentId}/commands
        // Gửi lệnh mã hóa RSA Hybrid từ Server -> Agent.

        public async Task<AgentCommandAckDto> SendAgentCommandAsync(
            string agentId,
            SendAgentCommandRequestDto commandRequest,
            CancellationToken cancellationToken = default)
        {
            ValidateAgentId(agentId);
            ArgumentNullException.ThrowIfNull(commandRequest);

            string requestUri =
                $"api/agents/{Uri.EscapeDataString(agentId.Trim())}/commands";

            using var response = await _httpClient.PostAsJsonAsync(
                ResolveUri(requestUri),
                commandRequest,
                cancellationToken);

            await EnsureSuccessAsync(response, cancellationToken);

            var ack = await response.Content.ReadFromJsonAsync<AgentCommandAckDto>(
                cancellationToken: cancellationToken);

            return ack ?? throw new InvalidDataException(
                $"API returned an empty command ACK response: {requestUri}");
        }

        // DELETE: api/agents/{agentId}/key
        // Thu hồi khóa công khai RSA của Agent trên Server và ngắt phiên TCP hiện tại.

        public async Task<RevokeAgentKeyResultDto> RevokeAgentKeyAsync(
            string agentId,
            CancellationToken cancellationToken = default)
        {
            ValidateAgentId(agentId);

            string requestUri =
                $"api/agents/{Uri.EscapeDataString(agentId.Trim())}/key";

            using var response = await _httpClient.DeleteAsync(
                ResolveUri(requestUri),
                cancellationToken);

            await EnsureSuccessAsync(response, cancellationToken);

            var result = await response.Content.ReadFromJsonAsync<RevokeAgentKeyResultDto>(
                cancellationToken: cancellationToken);

            return result ?? throw new InvalidDataException(
                $"API returned an empty revoke key response: {requestUri}");
        }

        // DELETE: api/agents/{agentId}
        // Xóa hẳn Agent cùng toàn bộ dữ liệu lịch sử và cảnh báo khỏi PostgreSQL.

        public async Task DeleteAgentAsync(
            string agentId,
            CancellationToken cancellationToken = default)
        {
            ValidateAgentId(agentId);

            string requestUri =
                $"api/agents/{Uri.EscapeDataString(agentId.Trim())}";

            using var response = await _httpClient.DeleteAsync(
                ResolveUri(requestUri),
                cancellationToken);

            await EnsureSuccessAsync(response, cancellationToken);
        }

        // =====================================================
        // AUDIT LOG API
        // =====================================================

        public Task<List<AuditLogDto>> GetAuditLogsAsync(
            int take = 100,
            CancellationToken cancellationToken = default)
        {
            take = Math.Clamp(take, 1, 500);
            return GetRequiredAsync<List<AuditLogDto>>(
                $"api/audit?take={take}", cancellationToken);
        }

        // =====================================================
        // METRICS API
        // =====================================================

        // GET: api/metrics/{agentId}
        // Hỗ trợ lọc thời gian và phân trang.

        public Task<PagedResultDto<MetricHistoryDto>>
            GetMetricHistoryAsync(
                string agentId,
                DateTimeOffset? fromUtc = null,
                DateTimeOffset? toUtc = null,
                int page = 1,
                int pageSize = 100,
                CancellationToken cancellationToken = default)
        {
            ValidateAgentId(agentId);
            ValidatePagination(page, pageSize);

            if (fromUtc.HasValue &&
                toUtc.HasValue &&
                fromUtc.Value > toUtc.Value)
            {
                throw new ArgumentException(
                    "FromUtc cannot be greater than ToUtc.");
            }

            string encodedAgentId =
                Uri.EscapeDataString(agentId.Trim());

            string query = BuildQuery(
                ("fromUtc", FormatDate(fromUtc)),
                ("toUtc", FormatDate(toUtc)),
                ("page", page.ToString(CultureInfo.InvariantCulture)),
                ("pageSize", pageSize.ToString(CultureInfo.InvariantCulture)));

            string requestUri =
                $"api/metrics/{encodedAgentId}{query}";

            return GetRequiredAsync<PagedResultDto<MetricHistoryDto>>(
                requestUri,
                cancellationToken);
        }

        // =====================================================
        // ALERTS API
        public Task<AlertSummaryDto> GetAlertSummaryAsync(
            CancellationToken cancellationToken = default)
        {
            return GetRequiredAsync<AlertSummaryDto>("api/alerts/summary", cancellationToken);
        }

        // =====================================================

        // GET: api/alerts
        // Hỗ trợ lọc Agent, AlertType, Severity,
        // ResourceKey, IsResolved và thời gian.

        public Task<PagedResultDto<AlertDto>> GetAlertsAsync(
            string? agentId = null,
            string? alertType = null,
            string? severity = null,
            string? resourceKey = null,
            bool? isResolved = null,
            DateTimeOffset? fromUtc = null,
            DateTimeOffset? toUtc = null,
            int page = 1,
            int pageSize = 100,
            CancellationToken cancellationToken = default)
        {
            ValidatePagination(page, pageSize);

            if (fromUtc.HasValue &&
                toUtc.HasValue &&
                fromUtc.Value > toUtc.Value)
            {
                throw new ArgumentException(
                    "FromUtc cannot be greater than ToUtc.");
            }

            string query = BuildQuery(
                ("agentId", NormalizeOptional(agentId)),
                ("alertType", NormalizeOptional(alertType)),
                ("severity", NormalizeOptional(severity)),
                ("resourceKey", NormalizeOptional(resourceKey)),
                ("isResolved", isResolved?.ToString().ToLowerInvariant()),
                ("fromUtc", FormatDate(fromUtc)),
                ("toUtc", FormatDate(toUtc)),
                ("page", page.ToString(CultureInfo.InvariantCulture)),
                ("pageSize", pageSize.ToString(CultureInfo.InvariantCulture)));

            return GetRequiredAsync<PagedResultDto<AlertDto>>(
                $"api/alerts{query}",
                cancellationToken);
        }

        // GET: api/alerts/{id}

        public Task<AlertDto?> GetAlertByIdAsync(
            long alertId,
            CancellationToken cancellationToken = default)
        {
            if (alertId <= 0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(alertId),
                    "Alert ID must be greater than zero.");
            }

            return GetOptionalAsync<AlertDto>(
                $"api/alerts/{alertId}",
                cancellationToken);
        }

        // =====================================================
        // RESOLVE ALERT
        // =====================================================

        // PUT: api/alerts/{id}/resolve

        public Task<AlertDto?> ResolveAlertAsync(
            long alertId,
            CancellationToken cancellationToken = default)
        {
            if (alertId <= 0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(alertId),
                    "Alert ID must be greater than zero.");
            }

            return PutOptionalAsync<AlertDto>(
                $"api/alerts/{alertId}/resolve",
                cancellationToken);
        }

        // =====================================================
        // HTTP GET - REQUIRED RESPONSE
        // =====================================================

        private async Task<T> GetRequiredAsync<T>(
            string requestUri,
            CancellationToken cancellationToken)
        {
            using var response = await _httpClient.GetAsync(
                ResolveUri(requestUri),
                cancellationToken);

            await EnsureSuccessAsync(
                response,
                cancellationToken);

            var result = await response.Content.ReadFromJsonAsync<T>(
                cancellationToken: cancellationToken);

            return result ?? throw new InvalidDataException(
                $"API returned an empty response: {requestUri}");
        }

        // =====================================================
        // HTTP GET - OPTIONAL RESPONSE
        // =====================================================

        private async Task<T?> GetOptionalAsync<T>(
            string requestUri,
            CancellationToken cancellationToken)
        {
            using var response = await _httpClient.GetAsync(
                ResolveUri(requestUri),
                cancellationToken);

            if (response.StatusCode == HttpStatusCode.NotFound)
                return default;

            await EnsureSuccessAsync(
                response,
                cancellationToken);

            return await response.Content.ReadFromJsonAsync<T>(
                cancellationToken: cancellationToken);
        }

        // =====================================================
        // HTTP PUT - OPTIONAL RESPONSE
        // =====================================================

        private async Task<T?> PutOptionalAsync<T>(
            string requestUri,
            CancellationToken cancellationToken)
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Put,
                ResolveUri(requestUri));

            using var response = await _httpClient.SendAsync(
                request,
                cancellationToken);

            if (response.StatusCode == HttpStatusCode.NotFound)
                return default;

            await EnsureSuccessAsync(
                response,
                cancellationToken);

            return await response.Content.ReadFromJsonAsync<T>(
                cancellationToken: cancellationToken);
        }

        // =====================================================
        // HTTP ERROR HANDLING
        // =====================================================

        private static async Task EnsureSuccessAsync(
            HttpResponseMessage response,
            CancellationToken cancellationToken)
        {
            if (response.IsSuccessStatusCode)
                return;

            string responseBody =
                await response.Content.ReadAsStringAsync(
                    cancellationToken);

            string message =
                $"API request failed. " +
                $"Status: {(int)response.StatusCode} " +
                $"{response.ReasonPhrase}. " +
                $"Response: {responseBody}";

            throw new HttpRequestException(
                message,
                null,
                response.StatusCode);
        }

        // =====================================================
        // QUERY STRING BUILDER
        // =====================================================

        private static string BuildQuery(
            params (string Key, string? Value)[] parameters)
        {
            var queryParts = parameters
                .Where(p => p.Value != null)
                .Select(p =>
                    $"{Uri.EscapeDataString(p.Key)}=" +
                    $"{Uri.EscapeDataString(p.Value!)}")
                .ToList();

            return queryParts.Count == 0
                ? string.Empty
                : "?" + string.Join("&", queryParts);
        }

        // =====================================================
        // VALIDATION HELPERS
        // =====================================================

        private static void ValidateAgentId(string agentId)
        {
            if (string.IsNullOrWhiteSpace(agentId))
            {
                throw new ArgumentException(
                    "AgentId cannot be empty.",
                    nameof(agentId));
            }
        }

        private static void ValidatePagination(
            int page,
            int pageSize)
        {
            if (page < 1)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(page),
                    "Page must be greater than zero.");
            }

            if (pageSize < 1 || pageSize > 500)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(pageSize),
                    "PageSize must be between 1 and 500.");
            }
        }

        private static string? NormalizeOptional(string? value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? null
                : value.Trim();
        }

        private static string? FormatDate(DateTimeOffset? value)
        {
            return value?.ToUniversalTime().ToString(
                "O",
                CultureInfo.InvariantCulture);
        }
    }
}
