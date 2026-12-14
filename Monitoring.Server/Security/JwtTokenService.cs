using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Monitoring.Server.Entities;

namespace Monitoring.Server.Security;

public sealed class JwtTokenService
{
    private const int Pbkdf2Iterations = 100_000;
    private readonly byte[] _secretBytes;
    private readonly string _issuer;
    private readonly string _audience;
    private readonly int _expiryMinutes;

    public JwtTokenService(IConfiguration configuration)
    {
        string? configuredSecret = configuration["Security:JwtSecret"];
        if (string.IsNullOrWhiteSpace(configuredSecret))
            configuredSecret = configuration["Security:DashboardApiKey"];

        string secret = !string.IsNullOrWhiteSpace(configuredSecret)
            ? configuredSecret
            : Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        if (secret.Length < 32)
            secret = secret.PadRight(32, '_');

        _secretBytes = Encoding.UTF8.GetBytes(secret);
        _issuer = configuration["Security:JwtIssuer"] ?? "Monitoring.Server";
        _audience = configuration["Security:JwtAudience"] ?? "Monitoring.Dashboard";
        _expiryMinutes = Math.Clamp(configuration.GetValue<int>("Security:JwtExpiryMinutes", 480), 5, 10080);
    }

    public static string HashPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            32);
        return $"pbkdf2-sha256${Pbkdf2Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool VerifyPassword(string password, string storedHash)
    {
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(storedHash))
            return false;

        string[] parts = storedHash.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256")
            return false;

        if (!int.TryParse(parts[1], out int iterations) || iterations < 10_000)
            return false;

        try
        {
            byte[] salt = Convert.FromBase64String(parts[2]);
            byte[] expected = Convert.FromBase64String(parts[3]);
            byte[] actual = Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                expected.Length);
            bool ok = CryptographicOperations.FixedTimeEquals(actual, expected);
            CryptographicOperations.ZeroMemory(actual);
            return ok;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public (string Token, DateTimeOffset ExpiresAtUtc) IssueToken(UserEntity user)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset expires = now.AddMinutes(_expiryMinutes);

        var header = new Dictionary<string, object>
        {
            ["alg"] = "HS256",
            ["typ"] = "JWT"
        };

        var payload = new Dictionary<string, object>
        {
            ["sub"] = user.Id.ToString(),
            ["name"] = user.Username,
            ["role"] = user.Role,
            ["iss"] = _issuer,
            ["aud"] = _audience,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = expires.ToUnixTimeSeconds()
        };

        string encodedHeader = Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(header));
        string encodedPayload = Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload));
        string signingInput = $"{encodedHeader}.{encodedPayload}";

        using var hmac = new HMACSHA256(_secretBytes);
        byte[] sig = hmac.ComputeHash(Encoding.ASCII.GetBytes(signingInput));
        return ($"{signingInput}.{Base64UrlEncode(sig)}", expires);
    }

    public ClaimsPrincipal? ValidateToken(string token)
    {
        string[] parts = token.Split('.');
        if (parts.Length != 3)
            return null;

        try
        {
            string signingInput = $"{parts[0]}.{parts[1]}";
            byte[] expectedSig;
            using (var hmac = new HMACSHA256(_secretBytes))
            {
                expectedSig = hmac.ComputeHash(Encoding.ASCII.GetBytes(signingInput));
            }

            byte[] actualSig = Base64UrlDecode(parts[2]);
            if (actualSig.Length != expectedSig.Length ||
                !CryptographicOperations.FixedTimeEquals(actualSig, expectedSig))
            {
                return null;
            }

            using JsonDocument doc = JsonDocument.Parse(Base64UrlDecode(parts[1]));
            JsonElement root = doc.RootElement;

            string? iss = root.TryGetProperty("iss", out var issEl) ? issEl.GetString() : null;
            string? aud = root.TryGetProperty("aud", out var audEl) ? audEl.GetString() : null;
            if (!string.Equals(iss, _issuer, StringComparison.Ordinal) ||
                !string.Equals(aud, _audience, StringComparison.Ordinal))
            {
                return null;
            }

            if (!root.TryGetProperty("exp", out var expEl) || !expEl.TryGetInt64(out long expUnix))
                return null;

            if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= expUnix)
                return null;

            string sub = root.TryGetProperty("sub", out var subEl) ? subEl.GetString() ?? "" : "";
            string name = root.TryGetProperty("name", out var nameEl) ? nameEl.GetString() ?? "" : "";
            string role = root.TryGetProperty("role", out var roleEl) ? roleEl.GetString() ?? "Viewer" : "Viewer";

            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, sub),
                new Claim(ClaimTypes.Name, name),
                new Claim(ClaimTypes.Role, role)
            };

            return new ClaimsPrincipal(new ClaimsIdentity(claims, "JwtBearer"));
        }
        catch
        {
            return null;
        }
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        string padded = input.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        return Convert.FromBase64String(padded);
    }
}
