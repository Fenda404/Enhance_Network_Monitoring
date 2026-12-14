using System;
using System.IO;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Monitoring.WPF.Services;

public sealed class MonitoringEndpointContext
{
    private readonly X509Certificate2? _trustedCaCert;

    public Uri BaseUri { get; private set; }
    public Uri HubUri { get; private set; }

    public MonitoringEndpointContext(string initialBaseUrl, string? trustedCaRelativePath = null)
    {
        BaseUri = NormalizeBaseUri(initialBaseUrl);
        HubUri = new Uri(BaseUri, "/monitoringHub");

        string caPath = string.IsNullOrWhiteSpace(trustedCaRelativePath)
            ? Path.Combine(AppContext.BaseDirectory, "certs", "monitoring_ca.crt")
            : (Path.IsPathRooted(trustedCaRelativePath)
                ? trustedCaRelativePath
                : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, trustedCaRelativePath)));

        if (File.Exists(caPath))
        {
            try
            {
                _trustedCaCert = X509CertificateLoader.LoadCertificateFromFile(caPath);
            }
            catch
            {
                _trustedCaCert = null;
            }
        }
    }

    public void UpdateServerUrl(string rawUrl)
    {
        BaseUri = NormalizeBaseUri(rawUrl);
        HubUri = new Uri(BaseUri, "/monitoringHub");
    }

    public Uri BuildUri(string relativePath)
    {
        string clean = relativePath.TrimStart('/');
        return new Uri(BaseUri, clean);
    }

    public static Uri NormalizeBaseUri(string rawUrl)
    {
        string trimmed = (rawUrl ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            throw new ArgumentException("Server URL is required.");

        if (!trimmed.Contains("://", StringComparison.Ordinal))
            trimmed = "https://" + trimmed;

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? parsed) ||
            (parsed.Scheme != Uri.UriSchemeHttp && parsed.Scheme != Uri.UriSchemeHttps))
        {
            throw new ArgumentException("Server URL must start with https:// or http://.");
        }

        string authority = parsed.GetLeftPart(UriPartial.Authority).TrimEnd('/') + "/";
        return new Uri(authority, UriKind.Absolute);
    }

    public HttpClientHandler CreateHttpHandler()
    {
        return new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = ValidateServerCertificate
        };
    }

    private bool ValidateServerCertificate(
        HttpRequestMessage request,
        X509Certificate2? certificate,
        X509Chain? chain,
        SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None)
            return true;

        if (certificate == null || _trustedCaCert == null)
            return false;

        // Cryptographically validate server cert against bundled project Root CA
        using var customChain = new X509Chain();
        customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        customChain.ChainPolicy.CustomTrustStore.Add(_trustedCaCert);

        // Allow connecting via IP/hostname if cert is directly signed by our trusted Root CA
        if ((errors & ~SslPolicyErrors.RemoteCertificateChainErrors & ~SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
            return false;

        return customChain.Build(certificate);
    }
}
