using System;

namespace Monitoring.WPF.Services;

public sealed class AuthSessionStore
{
    public string Token { get; private set; } = string.Empty;
    public string Username { get; private set; } = string.Empty;
    public string Role { get; private set; } = "Viewer";

    public bool IsAdmin => string.Equals(Role, "Admin", StringComparison.OrdinalIgnoreCase);

    public void SetJwtSession(string token, string username, string role)
    {
        Token = token ?? string.Empty;
        Username = username ?? string.Empty;
        Role = string.IsNullOrWhiteSpace(role) ? "Viewer" : role;
    }

    public void SetApiKeyFallback(string apiKey)
    {
        Token = apiKey ?? string.Empty;
        Username = "api-key";
        Role = "Admin";
    }
}
