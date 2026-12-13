using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace Monitoring.Server.Security;

public sealed class ApiKeyAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly IConfiguration _configuration;
    private readonly JwtTokenService _jwtTokenService;

    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IConfiguration configuration,
        JwtTokenService jwtTokenService)
        : base(options, logger, encoder)
    {
        _configuration = configuration;
        _jwtTokenService = jwtTokenService;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? supplied = null;
        string? authorization = Request.Headers.Authorization.FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(authorization) &&
            authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            supplied = authorization[7..].Trim();

        // SignalR WebSocket clients may send access_token in the query string.
        if (string.IsNullOrWhiteSpace(supplied) &&
            Request.Path.StartsWithSegments("/monitoringHub"))
            supplied = Request.Query["access_token"].FirstOrDefault();

        string expected = _configuration["Security:DashboardApiKey"] ?? string.Empty;
        if (string.IsNullOrWhiteSpace(supplied))
            return Task.FromResult(AuthenticateResult.NoResult());

        // Try JWT Bearer token first
        ClaimsPrincipal? jwtPrincipal = _jwtTokenService.ValidateToken(supplied);
        if (jwtPrincipal != null)
        {
            var jwtTicket = new AuthenticationTicket(jwtPrincipal, Scheme.Name);
            return Task.FromResult(AuthenticateResult.Success(jwtTicket));
        }

        if (string.IsNullOrWhiteSpace(expected))
            return Task.FromResult(AuthenticateResult.Fail("Invalid bearer token."));

        byte[] candidate = Encoding.UTF8.GetBytes(supplied);
        byte[] expectedBytes = Encoding.UTF8.GetBytes(expected);
        bool valid = candidate.Length == expectedBytes.Length &&
                     CryptographicOperations.FixedTimeEquals(candidate, expectedBytes);
        CryptographicOperations.ZeroMemory(candidate);
        CryptographicOperations.ZeroMemory(expectedBytes);
        if (!valid)
            return Task.FromResult(AuthenticateResult.Fail("Invalid Dashboard API key."));

        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, "dashboard-client"),
            new Claim(ClaimTypes.Name, "Monitoring Dashboard"),
            new Claim(ClaimTypes.Role, "Admin")
        };
        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name);
        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}
