using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

using Monitoring.Server.Configuration;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Services;

public sealed class EnrollmentOutcome
{
    public string AgentId { get; init; } = string.Empty;
    public string KeyId { get; init; } = string.Empty;
    public string Status { get; init; } = "ENROLLED";
    public string Message { get; init; } = string.Empty;
    public TrustedAgentKeyOptions Registration { get; init; } = new();
}

public sealed class KeyRevocationResult
{
    public bool Found { get; init; }
    public bool RemovedFromStaticRegistry { get; init; }
    public bool RemovedFromDynamicRegistry { get; init; }
    public string? DeletedPublicKeyFullPath { get; init; }
    public string Message { get; init; } = string.Empty;
}

/// <summary>
/// Quản lý hợp nhất danh sách khóa công khai RSA của các Agent:
/// 1) Bảng tĩnh từ appsettings.json (TcpServer:AgentKeyRegistry) — luôn ưu tiên cao hơn.
/// 2) Bảng động từ quá trình tự đăng ký qua Enrollment Token (keys/enrolled_agents.json).
/// Hỗ trợ tự động cấp phát AgentId/KeyId khi Agent gửi 'AUTO' và thu hồi khóa trực tiếp không cần restart Server.
/// </summary>
public sealed class AgentKeyRegistryStore
{
    private static readonly Regex SafeIdentifierRegex =
        new("^[A-Za-z0-9._-]{2,100}$", RegexOptions.Compiled);

    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly TcpServerOptions _options;
    private readonly IHostEnvironment _environment;
    private readonly ILogger<AgentKeyRegistryStore> _logger;
    private readonly object _syncRoot = new();

    private readonly Dictionary<string, TrustedAgentKeyOptions> _dynamicRegistry =
        new(StringComparer.OrdinalIgnoreCase);

    public AgentKeyRegistryStore(
        IOptions<TcpServerOptions> options,
        IHostEnvironment environment,
        ILogger<AgentKeyRegistryStore> logger)
    {
        _options = options.Value;
        _environment = environment;
        _logger = logger;

        LoadDynamicRegistryFromDisk();
    }

    public bool TryGetAgentKey(string agentId, out TrustedAgentKeyOptions? registration)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            registration = null;
            return false;
        }

        lock (_syncRoot)
        {
            return TryGetAgentKeyUnsafe(agentId, out registration);
        }
    }

    public void VerifyEnrollmentToken(string? suppliedToken)
    {
        if (!_options.EnableAutoEnrollment)
            throw new CryptographicException("Automatic Agent enrollment is disabled on Monitoring.Server.");

        string expected = _options.EnrollmentToken ?? string.Empty;
        if (string.IsNullOrWhiteSpace(expected) || expected.Length < 16 ||
            expected.StartsWith("CHANGE_", StringComparison.Ordinal))
        {
            throw new CryptographicException("Monitoring.Server does not have a valid TcpServer:EnrollmentToken configured.");
        }

        string candidate = suppliedToken ?? string.Empty;
        byte[] expectedBytes = Encoding.UTF8.GetBytes(expected);
        byte[] candidateBytes = Encoding.UTF8.GetBytes(candidate);
        bool matches = expectedBytes.Length == candidateBytes.Length &&
                       CryptographicOperations.FixedTimeEquals(expectedBytes, candidateBytes);
        CryptographicOperations.ZeroMemory(expectedBytes);
        CryptographicOperations.ZeroMemory(candidateBytes);

        if (!matches)
            throw new CryptographicException("Invalid Agent enrollment token.");
    }

    public EnrollmentOutcome EnrollAgent(
        AgentEnrollmentRequestDto request,
        byte[] validatedSpkiDer,
        string normalizedPublicKeyPem)
    {
        ArgumentNullException.ThrowIfNull(request);

        string rawAgentId = (request.AgentId ?? string.Empty).Trim();
        string rawKeyId = (request.KeyId ?? string.Empty).Trim();

        bool autoAssignAgentId =
            string.IsNullOrWhiteSpace(rawAgentId) ||
            string.Equals(rawAgentId, "AUTO", StringComparison.OrdinalIgnoreCase) ||
            rawAgentId.StartsWith("AUTO-", StringComparison.OrdinalIgnoreCase);

        bool autoAssignKeyId =
            autoAssignAgentId ||
            string.IsNullOrWhiteSpace(rawKeyId) ||
            string.Equals(rawKeyId, "AUTO", StringComparison.OrdinalIgnoreCase);

        byte[] incomingFingerprint = SHA256.HashData(validatedSpkiDer);

        lock (_syncRoot)
        {
            string agentId;
            string keyId;

            if (autoAssignAgentId)
            {
                if (TryFindByPublicKeyFingerprintUnsafe(incomingFingerprint, out string? existingId, out TrustedAgentKeyOptions? existingEntry) &&
                    existingId != null && existingEntry != null)
                {
                    if (!existingEntry.Enabled)
                        throw new CryptographicException($"Agent '{existingId}' is disabled and cannot be enrolled.");

                    if (existingEntry.ValidUntilUtc.HasValue && existingEntry.ValidUntilUtc.Value <= DateTimeOffset.UtcNow)
                        throw new CryptographicException($"Agent '{existingId}' key registration has expired.");

                    if (!IsSameHostnameForKey(existingId, existingEntry, request.Hostname))
                    {
                        string boundHost = string.IsNullOrWhiteSpace(existingEntry.Hostname)
                            ? existingId
                            : $"{existingEntry.Hostname} ({existingId})";
                        throw new CryptographicException(
                            $"RSA public key already belongs to host '{boundHost}'. Generate a new agent_private.pem (--new-key) for '{request.Hostname}'.");
                    }

                    if (string.IsNullOrWhiteSpace(existingEntry.Hostname) && !string.IsNullOrWhiteSpace(request.Hostname))
                    {
                        existingEntry.Hostname = request.Hostname.Trim();
                        PersistDynamicRegistryUnsafe();
                    }

                    _logger.LogInformation(
                        "Auto-enrollment matched existing RSA public key -> returning existing AgentId {AgentId} (KeyId: {KeyId}).",
                        existingId, existingEntry.KeyId);

                    return new EnrollmentOutcome
                    {
                        AgentId = existingId,
                        KeyId = existingEntry.KeyId,
                        Status = "ALREADY_ENROLLED",
                        Message = $"Recovered existing identity '{existingId}' for this RSA key.",
                        Registration = existingEntry
                    };
                }

                agentId = GenerateUniqueAgentIdUnsafe(request.Hostname);
                keyId = autoAssignKeyId ? GenerateKeyId(agentId) : rawKeyId;
            }
            else
            {
                agentId = rawAgentId;
                keyId = autoAssignKeyId ? GenerateKeyId(agentId) : rawKeyId;

                if (!SafeIdentifierRegex.IsMatch(agentId))
                    throw new InvalidDataException("AgentId contains unsupported characters for auto-enrollment.");
            }

            if (!SafeIdentifierRegex.IsMatch(keyId))
                throw new InvalidDataException("KeyId contains unsupported characters for auto-enrollment.");

            if (TryGetAgentKeyUnsafe(agentId, out var existing) && existing != null)
            {
                if (!existing.Enabled)
                    throw new CryptographicException($"Agent '{agentId}' is disabled and cannot be enrolled.");

                if (existing.ValidUntilUtc.HasValue && existing.ValidUntilUtc.Value <= DateTimeOffset.UtcNow)
                    throw new CryptographicException($"Agent '{agentId}' key registration has expired.");

                if (!string.Equals(existing.KeyId, keyId, StringComparison.Ordinal))
                    throw new CryptographicException($"Agent '{agentId}' is already registered with a different KeyId.");

                if (MatchesStoredPublicKey(existing.PublicKeyPath, incomingFingerprint))
                {
                    _logger.LogInformation(
                        "Agent {AgentId} (KeyId: {KeyId}) verified idempotent re-enrollment.",
                        agentId, keyId);

                    return new EnrollmentOutcome
                    {
                        AgentId = agentId,
                        KeyId = existing.KeyId,
                        Status = "ALREADY_ENROLLED",
                        Message = $"Agent '{agentId}' is already enrolled with this RSA public key.",
                        Registration = existing
                    };
                }

                throw new CryptographicException(
                    $"Agent '{agentId}' is already registered with a different RSA public key.");
            }

            string relativeKeyPath = $"keys/agents/{agentId}_public.pem";
            string agentsKeysDir = Path.GetFullPath(Path.Combine(_environment.ContentRootPath, "keys", "agents"));
            string targetFullPath = Path.GetFullPath(Path.Combine(_environment.ContentRootPath, relativeKeyPath));

            string dirPrefix = agentsKeysDir.EndsWith(Path.DirectorySeparatorChar)
                ? agentsKeysDir
                : agentsKeysDir + Path.DirectorySeparatorChar;

            if (!targetFullPath.StartsWith(dirPrefix, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Resolved public key path escapes the trusted keys/agents directory.");

            Directory.CreateDirectory(agentsKeysDir);
            File.WriteAllText(targetFullPath, normalizedPublicKeyPem, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            var registration = new TrustedAgentKeyOptions
            {
                KeyId = keyId,
                PublicKeyPath = relativeKeyPath,
                Hostname = (request.Hostname ?? string.Empty).Trim(),
                Enabled = true,
                ValidUntilUtc = null
            };

            _dynamicRegistry[agentId] = registration;
            PersistDynamicRegistryUnsafe();

            _logger.LogInformation(
                "Auto-enrolled Agent {AgentId} (KeyId: {KeyId}, AutoId: {AutoId}, Hostname: {Hostname}, OS: {Os}) -> {KeyPath}.",
                agentId, keyId, autoAssignAgentId, request.Hostname, request.OperatingSystem, relativeKeyPath);

            return new EnrollmentOutcome
            {
                AgentId = agentId,
                KeyId = keyId,
                Status = "ENROLLED",
                Message = autoAssignAgentId
                    ? $"Server auto-assigned AgentId '{agentId}' and enrolled successfully."
                    : $"Agent '{agentId}' enrolled successfully via Enrollment Token.",
                Registration = registration
            };
        }
    }

    public KeyRevocationResult RevokeAgentKey(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId))
            return new KeyRevocationResult { Found = false, Message = "AgentId cannot be empty." };

        string trimmedId = agentId.Trim();

        lock (_syncRoot)
        {
            string? keyPathToDelete = null;

            bool removedDynamic = _dynamicRegistry.Remove(trimmedId, out TrustedAgentKeyOptions? dynamicEntry);
            if (dynamicEntry != null)
                keyPathToDelete = dynamicEntry.PublicKeyPath;

            bool removedStatic = _options.AgentKeyRegistry.Remove(trimmedId, out TrustedAgentKeyOptions? staticEntry);
            if (keyPathToDelete == null && staticEntry != null)
                keyPathToDelete = staticEntry.PublicKeyPath;

            if (!removedDynamic && !removedStatic)
            {
                return new KeyRevocationResult
                {
                    Found = false,
                    Message = $"Agent '{trimmedId}' was not found in the trusted key registry."
                };
            }

            if (removedDynamic)
                PersistDynamicRegistryUnsafe();

            string? deletedFullPath = null;
            if (!string.IsNullOrWhiteSpace(keyPathToDelete))
            {
                string agentsKeysDir = Path.GetFullPath(Path.Combine(_environment.ContentRootPath, "keys", "agents"));
                string fullPath = ResolvePath(keyPathToDelete);
                string dirPrefix = agentsKeysDir.EndsWith(Path.DirectorySeparatorChar)
                    ? agentsKeysDir
                    : agentsKeysDir + Path.DirectorySeparatorChar;

                if (fullPath.StartsWith(dirPrefix, StringComparison.OrdinalIgnoreCase) && File.Exists(fullPath))
                {
                    File.Delete(fullPath);
                    deletedFullPath = fullPath;
                }
            }

            string note = removedStatic
                ? " (Note: This Agent was also defined statically in appsettings.json; remove it from appsettings.json if you want the revocation to survive Server restarts.)"
                : string.Empty;

            _logger.LogWarning(
                "Revoked RSA key for Agent {AgentId} (Dynamic={Dynamic}, Static={Static}, DeletedFile={DeletedFile}).",
                trimmedId, removedDynamic, removedStatic, deletedFullPath ?? "None");

            return new KeyRevocationResult
            {
                Found = true,
                RemovedFromDynamicRegistry = removedDynamic,
                RemovedFromStaticRegistry = removedStatic,
                DeletedPublicKeyFullPath = deletedFullPath,
                Message = $"Revoked RSA key for Agent '{trimmedId}'. The Agent can now re-enroll with a new key.{note}"
            };
        }
    }

    private static string NormalizeHostToken(string? hostname)
    {
        string rawHost = (hostname ?? string.Empty).Trim().ToUpperInvariant();
        string cleanHost = Regex.Replace(rawHost, "[^A-Z0-9-]", "-");
        cleanHost = Regex.Replace(cleanHost, "-{2,}", "-").Trim('-');
        if (string.IsNullOrWhiteSpace(cleanHost))
            cleanHost = "NODE";
        if (cleanHost.Length > 20)
            cleanHost = cleanHost[..20].TrimEnd('-');
        return cleanHost;
    }

    private static bool IsSameHostnameForKey(string existingAgentId, TrustedAgentKeyOptions existingEntry, string? incomingHostname)
    {
        string incomingNorm = NormalizeHostToken(incomingHostname);
        if (!string.IsNullOrWhiteSpace(existingEntry.Hostname))
            return string.Equals(NormalizeHostToken(existingEntry.Hostname), incomingNorm, StringComparison.OrdinalIgnoreCase);

        // Fallback for legacy enrolled_agents.json entries lacking Hostname: AGT-<HOST>-<6HEX>
        if (existingAgentId.StartsWith("AGT-", StringComparison.OrdinalIgnoreCase) && existingAgentId.Length > 11 && existingAgentId[^7] == '-')
        {
            string embeddedHost = existingAgentId[4..^7];
            return string.Equals(embeddedHost, incomingNorm, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private string GenerateUniqueAgentIdUnsafe(string? hostname)
    {
        string cleanHost = NormalizeHostToken(hostname);

        for (int attempt = 0; attempt < 32; attempt++)
        {
            string suffix = Convert.ToHexString(RandomNumberGenerator.GetBytes(3));
            string candidate = $"AGT-{cleanHost}-{suffix}";
            string keyFile = Path.Combine(_environment.ContentRootPath, "keys", "agents", $"{candidate}_public.pem");

            if (!TryGetAgentKeyUnsafe(candidate, out _) && !File.Exists(keyFile))
                return candidate;
        }

        return $"AGT-{Guid.NewGuid():N}"[..20].ToUpperInvariant();
    }

    private static string GenerateKeyId(string agentId)
    {
        string normalized = agentId.ToLowerInvariant();
        string suffix = Convert.ToHexString(RandomNumberGenerator.GetBytes(2)).ToLowerInvariant();
        string candidate = $"key-{normalized}-{suffix}";
        return candidate.Length <= 100 ? candidate : candidate[..100];
    }

    private bool TryFindByPublicKeyFingerprintUnsafe(
        byte[] incomingFingerprint,
        out string? matchedAgentId,
        out TrustedAgentKeyOptions? matchedRegistration)
    {
        foreach (var kv in _options.AgentKeyRegistry)
        {
            if (MatchesStoredPublicKey(kv.Value.PublicKeyPath, incomingFingerprint))
            {
                matchedAgentId = kv.Key;
                matchedRegistration = kv.Value;
                return true;
            }
        }

        foreach (var kv in _dynamicRegistry)
        {
            if (MatchesStoredPublicKey(kv.Value.PublicKeyPath, incomingFingerprint))
            {
                matchedAgentId = kv.Key;
                matchedRegistration = kv.Value;
                return true;
            }
        }

        matchedAgentId = null;
        matchedRegistration = null;
        return false;
    }

    private bool TryGetAgentKeyUnsafe(string agentId, out TrustedAgentKeyOptions? registration)
    {
        if (_options.AgentKeyRegistry.TryGetValue(agentId, out var staticEntry))
        {
            registration = staticEntry;
            return true;
        }

        return _dynamicRegistry.TryGetValue(agentId, out registration);
    }

    private bool MatchesStoredPublicKey(string configuredPath, byte[] incomingFingerprint)
    {
        try
        {
            string fullPath = ResolvePath(configuredPath);
            if (!File.Exists(fullPath))
                return false;

            using RSA existingRsa = RSA.Create();
            existingRsa.ImportFromPem(File.ReadAllText(fullPath));
            byte[] existingFingerprint = SHA256.HashData(existingRsa.ExportSubjectPublicKeyInfo());
            return CryptographicOperations.FixedTimeEquals(existingFingerprint, incomingFingerprint);
        }
        catch
        {
            return false;
        }
    }

    private void LoadDynamicRegistryFromDisk()
    {
        string registryPath = ResolvePath(_options.DynamicRegistryPath);
        if (!File.Exists(registryPath))
            return;

        try
        {
            string json = File.ReadAllText(registryPath, Encoding.UTF8);
            var loaded = JsonSerializer.Deserialize<Dictionary<string, TrustedAgentKeyOptions>>(json);
            if (loaded == null)
                return;

            lock (_syncRoot)
            {
                foreach (var kv in loaded)
                {
                    if (!string.IsNullOrWhiteSpace(kv.Key) && kv.Value != null)
                        _dynamicRegistry[kv.Key] = kv.Value;
                }
            }

            _logger.LogInformation(
                "Loaded {Count} dynamically enrolled Agent key(s) from {Path}.",
                _dynamicRegistry.Count, registryPath);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Unable to read dynamic Agent key registry at {Path}.", registryPath);
        }
    }

    private void PersistDynamicRegistryUnsafe()
    {
        string registryPath = ResolvePath(_options.DynamicRegistryPath);
        string? directory = Path.GetDirectoryName(registryPath);
        if (!string.IsNullOrWhiteSpace(directory))
            Directory.CreateDirectory(directory);

        string tempPath = registryPath + ".tmp";
        string json = JsonSerializer.Serialize(_dynamicRegistry, PrettyJsonOptions);
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, registryPath, overwrite: true);
    }

    private string ResolvePath(string configuredPath)
    {
        if (Path.IsPathRooted(configuredPath))
            return Path.GetFullPath(configuredPath);

        return Path.GetFullPath(Path.Combine(_environment.ContentRootPath, configuredPath));
    }
}
