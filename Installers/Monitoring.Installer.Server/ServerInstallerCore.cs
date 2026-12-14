using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace Monitoring.Installer.Server;

public sealed class ServerInstallOptions
{
    public string InstallDir { get; set; } = @"C:\Program Files\Realtime Networking Monitoring";
    public string PostgresConnectionString { get; set; } = "Host=localhost;Port=5432;Database=MonitoringDB;Username=postgres;Password=Tandat@123";
    public int HttpsPort { get; set; } = 7029;
    public int HttpPort { get; set; } = 5224;
    public int WebPort { get; set; } = 5173;
    public int TcpPort { get; set; } = 9000;
    public string InitialAdminUsername { get; set; } = "admin";
    public string InitialAdminPassword { get; set; } = "";
    public string EnrollmentToken { get; set; } = "9b42c81a7e5d4f10";

    // TLS & Certificate settings
    public bool UseCustomCert { get; set; } = false;
    public string CustomCertPemPath { get; set; } = "";
    public string CustomCertKeyPath { get; set; } = "";
    public string ExtraSanEntries { get; set; } = "";
    public bool TrustCaAndGenerateCert { get; set; } = true;
    public bool ExportTrustBundle { get; set; } = true;

    public bool ConfigureFirewall { get; set; } = true;
    public bool CreateShortcuts { get; set; } = true;
    public bool LaunchAfterInstall { get; set; } = true;
}

public static class ServerInstallerCore
{
    private const string PfxPassword = "RNM-TLS-Prod-2026!";

    public static string GetDetectedSanPreview()
    {
        var items = new List<string> { "localhost", "monitoring.local", Environment.MachineName, "127.0.0.1" };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "127.0.0.1" };
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && seen.Add(ua.Address.ToString()))
                        items.Add(ua.Address.ToString());
                }
            }
        }
        catch { }
        return string.Join(", ", items);
    }

    public static string GetBundledCaSummary()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            string? resName = asm.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith("payload.zip", StringComparison.OrdinalIgnoreCase));
            if (resName == null) return "Bundled Root CA not found";

            using Stream? s = asm.GetManifestResourceStream(resName);
            if (s == null) return "Bundled Root CA unavailable";
            using var archive = new ZipArchive(s, ZipArchiveMode.Read);
            var entry = archive.GetEntry("Server/certs/monitoring_ca.crt");
            if (entry == null) return "monitoring_ca.crt not in payload";
            using var es = entry.Open();
            using var ms = new MemoryStream();
            es.CopyTo(ms);
            var cert = X509CertificateLoader.LoadCertificate(ms.ToArray());
            return $"Subject: {cert.Subject}\nThumbprint: {cert.Thumbprint} | Valid until: {cert.NotAfter:yyyy-MM-dd}";
        }
        catch (Exception ex)
        {
            return $"CA inspect error: {ex.Message}";
        }
    }

    public static async Task RunInstallAsync(
        ServerInstallOptions opts,
        Action<string> log,
        Action<int> progress)
    {
        await Task.Run(() =>
        {
            progress(5);
            log("1/6 Stopping existing Monitoring processes...");
            StopRunningProcesses(log);

            progress(15);
            log($"2/6 Extracting Server, Web & WPF binaries to: {opts.InstallDir}");
            Directory.CreateDirectory(opts.InstallDir);
            ExtractPayload(opts.InstallDir);

            progress(45);
            string serverDir = Path.Combine(opts.InstallDir, "Server");
            string webDir = Path.Combine(opts.InstallDir, "Web");
            string wpfDir = Path.Combine(opts.InstallDir, "WPF");

            log("3/6 Provisioning TLS Certificates (TLSv1.2 + TLSv1.3)...");
            ProvisionTlsCertificates(opts, serverDir, wpfDir, opts.InstallDir, log);

            progress(65);
            log("4/6 Writing production appsettings.json configurations...");
            ConfigureSettings(opts, serverDir, webDir, wpfDir);

            progress(80);
            if (opts.ConfigureFirewall)
            {
                log("5/6 Configuring Windows Defender Firewall inbound rules...");
                ConfigureFirewallRules(opts);
            }

            progress(90);
            WriteLauncherScripts(opts, serverDir, webDir);
            if (opts.CreateShortcuts)
            {
                log("6/6 Creating Desktop & Start Menu shortcuts...");
                CreateShortcuts(opts.InstallDir, wpfDir);
            }

            if (opts.LaunchAfterInstall)
            {
                log("Starting Monitoring.Server, Monitoring.Web & Monitoring.WPF...");
                LaunchStack(opts, serverDir, webDir, wpfDir);
            }

            progress(100);
            log("DONE! Server Suite installed successfully with TLS enabled.");
        });
    }

    private static void StopRunningProcesses(Action<string> log)
    {
        foreach (string procName in new[] { "Monitoring.Server", "Monitoring.Web", "Monitoring.WPF" })
        {
            foreach (var p in Process.GetProcessesByName(procName))
            {
                try
                {
                    p.Kill(entireProcessTree: true);
                    p.WaitForExit(3000);
                    log($"   Stopped running {procName} (PID {p.Id}).");
                }
                catch { }
            }
        }
    }

    private static void ExtractPayload(string installDir)
    {
        var asm = Assembly.GetExecutingAssembly();
        string? resName = asm.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith("payload.zip", StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException("Embedded payload.zip not found.");

        using Stream? stream = asm.GetManifestResourceStream(resName)
            ?? throw new InvalidOperationException("Unable to open payload.zip stream.");
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        archive.ExtractToDirectory(installDir, overwriteFiles: true);
    }

    private static void ProvisionTlsCertificates(
        ServerInstallOptions opts,
        string serverDir,
        string wpfDir,
        string installDir,
        Action<string> log)
    {
        string certsDir = Path.Combine(serverDir, "certs");
        string caPfxPath = Path.Combine(certsDir, "monitoring_ca.pfx");
        string caCrtPath = Path.Combine(certsDir, "monitoring_ca.crt");
        string srvPfxPath = Path.Combine(certsDir, "server_tls.pfx");
        string srvCrtPath = Path.Combine(certsDir, "server_tls.crt");

        Directory.CreateDirectory(certsDir);
        Directory.CreateDirectory(Path.Combine(wpfDir, "certs"));

        if (opts.UseCustomCert)
        {
            if (!File.Exists(opts.CustomCertPemPath) || !File.Exists(opts.CustomCertKeyPath))
                throw new FileNotFoundException("Custom certificate (.pem) and private key (.key) files are both required.");

            using var customCert = X509Certificate2.CreateFromPemFile(opts.CustomCertPemPath, opts.CustomCertKeyPath);
            byte[] pfxBytes = customCert.Export(X509ContentType.Pfx, PfxPassword);
            File.WriteAllBytes(srvPfxPath, pfxBytes);
            File.Copy(opts.CustomCertPemPath, srvCrtPath, overwrite: true);
            File.Copy(opts.CustomCertPemPath, caCrtPath, overwrite: true);
            File.Copy(opts.CustomCertPemPath, Path.Combine(wpfDir, "certs", "monitoring_ca.crt"), overwrite: true);
            log($"   Imported custom certificate: {customCert.Subject} (Thumbprint {customCert.Thumbprint[..12]}...).");

            if (opts.TrustCaAndGenerateCert)
                InstallToRootStore(X509CertificateLoader.LoadCertificateFromFile(srvCrtPath), log);
        }
        else
        {
            if (!File.Exists(caPfxPath) || !File.Exists(caCrtPath))
                throw new FileNotFoundException("Bundled Root CA files missing in Server/certs.");

            var caCertWithKey = X509CertificateLoader.LoadPkcs12FromFile(caPfxPath, PfxPassword, X509KeyStorageFlags.Exportable);
            var caPublic = X509CertificateLoader.LoadCertificateFromFile(caCrtPath);

            if (opts.TrustCaAndGenerateCert)
            {
                InstallToRootStore(caPublic, log);

                using RSA leafKey = RSA.Create(2048);
                var req = new CertificateRequest(
                    "CN=monitoring.local, O=Realtime Networking Monitoring, OU=Nhom 1 - De tai 1",
                    leafKey,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1);

                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                    new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
                // Required by Python 3.13/3.14 OpenSSL X509_V_FLAG_X509_STRICT:
                req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
                req.CertificateExtensions.Add(
                    X509AuthorityKeyIdentifierExtension.CreateFromCertificate(caCertWithKey, includeKeyIdentifier: true, includeIssuerAndSerial: true));

                var san = new SubjectAlternativeNameBuilder();
                var addedDns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var addedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                void AddSanToken(string token)
                {
                    token = token.Trim();
                    if (string.IsNullOrEmpty(token)) return;
                    if (IPAddress.TryParse(token, out var ip))
                    {
                        if (addedIps.Add(ip.ToString()))
                        {
                            san.AddIpAddress(ip);
                            log($"   SAN IP: {ip}");
                        }
                    }
                    else if (addedDns.Add(token))
                    {
                        san.AddDnsName(token);
                        log($"   SAN DNS: {token}");
                    }
                }

                AddSanToken("localhost");
                AddSanToken("monitoring.local");
                AddSanToken(Environment.MachineName);
                AddSanToken("127.0.0.1");

                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                            AddSanToken(ua.Address.ToString());
                    }
                }

                if (!string.IsNullOrWhiteSpace(opts.ExtraSanEntries))
                {
                    foreach (var part in opts.ExtraSanEntries.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                        AddSanToken(part);
                }

                req.CertificateExtensions.Add(san.Build());

                byte[] serial = RandomNumberGenerator.GetBytes(12);
                serial[0] &= 0x7F;
                using X509Certificate2 signedLeaf = req.Create(
                    caCertWithKey,
                    DateTimeOffset.UtcNow.AddDays(-1),
                    DateTimeOffset.UtcNow.AddYears(5),
                    serial);

                using X509Certificate2 leafWithPrivateKey = signedLeaf.CopyWithPrivateKey(leafKey);
                File.WriteAllBytes(srvPfxPath, leafWithPrivateKey.Export(X509ContentType.Pfx, PfxPassword));
                File.WriteAllText(srvCrtPath, signedLeaf.ExportCertificatePem());
                log($"   Issued SAN Server TLS cert with AKI + SKI (Thumbprint {signedLeaf.Thumbprint[..12]}...).");
            }

            File.Copy(caCrtPath, Path.Combine(wpfDir, "certs", "monitoring_ca.crt"), overwrite: true);
        }

        if (opts.ExportTrustBundle)
        {
            string exportDir = Path.Combine(installDir, "AgentTrustExport");
            Directory.CreateDirectory(exportDir);
            if (File.Exists(caCrtPath))
                File.Copy(caCrtPath, Path.Combine(exportDir, "monitoring_ca.crt"), overwrite: true);
            string srvPub = Path.Combine(serverDir, "keys", "server_public.pem");
            if (File.Exists(srvPub))
                File.Copy(srvPub, Path.Combine(exportDir, "server_public.pem"), overwrite: true);
            log($"   Exported Agent trust bundle to: {exportDir}");
        }
    }

    private static void InstallToRootStore(X509Certificate2 cert, Action<string> log)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        bool exists = store.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, false).Count > 0;
        if (!exists)
        {
            store.Add(cert);
            log($"   Installed certificate ({cert.Thumbprint[..12]}...) to LocalMachine\\Root.");
        }
        else
        {
            log($"   Certificate ({cert.Thumbprint[..12]}...) already in LocalMachine\\Root.");
        }
    }

    private static void ConfigureSettings(ServerInstallOptions opts, string serverDir, string webDir, string wpfDir)
    {
        string srvCfgPath = Path.Combine(serverDir, "appsettings.json");
        var srvRoot = JsonNode.Parse(File.ReadAllText(srvCfgPath))!.AsObject();
        srvRoot["ConnectionStrings"]!["DefaultConnection"] = opts.PostgresConnectionString;
        srvRoot["KestrelConfig"] = new JsonObject
        {
            ["HttpsPort"] = opts.HttpsPort,
            ["HttpPort"] = opts.HttpPort,
            ["EnableHttpEndpoint"] = true
        };
        var tcp = srvRoot["TcpServer"]!.AsObject();
        tcp["IpAddress"] = "0.0.0.0";
        tcp["Port"] = opts.TcpPort;
        tcp["EnrollmentToken"] = opts.EnrollmentToken;
        tcp["UseTls"] = true;
        tcp["CertificatePath"] = "certs/server_tls.pfx";
        tcp["CertificatePassword"] = PfxPassword;

        var sec = srvRoot["Security"]!.AsObject();
        sec["InitialAdminUsername"] = string.IsNullOrWhiteSpace(opts.InitialAdminUsername) ? "admin" : opts.InitialAdminUsername.Trim();
        if (!string.IsNullOrEmpty(opts.InitialAdminPassword))
            sec["InitialAdminPassword"] = opts.InitialAdminPassword;

        File.WriteAllText(srvCfgPath, srvRoot.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));

        string webCfgPath = Path.Combine(webDir, "appsettings.json");
        var webRoot = JsonNode.Parse(File.ReadAllText(webCfgPath))!.AsObject();
        webRoot["Urls"] = $"http://0.0.0.0:{opts.WebPort}";
        webRoot["WebHost"] = new JsonObject
        {
            ["DefaultServerUrl"] = $"https://localhost:{opts.HttpsPort}",
            ["FallbackServerUrl"] = $"http://127.0.0.1:{opts.HttpPort}",
            ["AllowInsecureBackendTls"] = true
        };
        File.WriteAllText(webCfgPath, webRoot.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));

        string wpfCfgPath = Path.Combine(wpfDir, "appsettings.json");
        var wpfRoot = JsonNode.Parse(File.ReadAllText(wpfCfgPath))!.AsObject();
        wpfRoot["Monitoring"] = new JsonObject
        {
            ["ApiBaseUrl"] = $"https://localhost:{opts.HttpsPort}/",
            ["HubUrl"] = $"https://localhost:{opts.HttpsPort}/monitoringHub",
            ["TrustedCaPath"] = "certs/monitoring_ca.crt",
            ["RequestTimeoutSeconds"] = 30
        };
        File.WriteAllText(wpfCfgPath, wpfRoot.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    private static void ConfigureFirewallRules(ServerInstallOptions opts)
    {
        string ports = $"{opts.HttpsPort},{opts.HttpPort},{opts.WebPort},{opts.TcpPort}";
        RunHidden("netsh", "advfirewall firewall delete rule name=\"RealtimeNetworkingMonitoring-Server\"");
        RunHidden("netsh", $"advfirewall firewall add rule name=\"RealtimeNetworkingMonitoring-Server\" dir=in action=allow protocol=TCP localport={ports} profile=any");
    }

    private static void WriteLauncherScripts(ServerInstallOptions opts, string serverDir, string webDir)
    {
        string startBat = $@"@echo off
cd /d ""{serverDir}""
start ""Monitoring.Server (TLS)"" ""{Path.Combine(serverDir, "Monitoring.Server.exe")}""
timeout /t 2 /nobreak >nul
cd /d ""{webDir}""
start ""Monitoring.Web (0.0.0.0:{opts.WebPort})"" ""{Path.Combine(webDir, "Monitoring.Web.exe")}"" --urls ""http://0.0.0.0:{opts.WebPort}""
echo Server & Web Dashboard started!
";
        File.WriteAllText(Path.Combine(opts.InstallDir, "Start-Monitoring-Stack.bat"), startBat, Encoding.ASCII);

        string stopBat = @"@echo off
taskkill /F /IM Monitoring.Server.exe >nul 2>&1
taskkill /F /IM Monitoring.Web.exe >nul 2>&1
taskkill /F /IM Monitoring.WPF.exe >nul 2>&1
echo All Monitoring processes stopped.
";
        File.WriteAllText(Path.Combine(opts.InstallDir, "Stop-Monitoring-Stack.bat"), stopBat, Encoding.ASCII);
    }

    private static void CreateShortcuts(string installDir, string wpfDir)
    {
        string desktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        string startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu), "Programs", "Realtime Networking Monitoring");
        Directory.CreateDirectory(startMenu);

        string wpfExe = Path.Combine(wpfDir, "Monitoring.WPF.exe");
        string startBat = Path.Combine(installDir, "Start-Monitoring-Stack.bat");

        string ps = $@"
$wsh = New-Object -ComObject WScript.Shell
foreach ($dir in @('{desktop.Replace("'", "''")}', '{startMenu.Replace("'", "''")}')) {{
  $s1 = $wsh.CreateShortcut((Join-Path $dir 'Realtime Networking Monitoring (WPF).lnk'))
  $s1.TargetPath = '{wpfExe.Replace("'", "''")}'
  $s1.WorkingDirectory = '{wpfDir.Replace("'", "''")}'
  $s1.Save()

  $s2 = $wsh.CreateShortcut((Join-Path $dir 'Start Monitoring Server & Web.lnk'))
  $s2.TargetPath = '{startBat.Replace("'", "''")}'
  $s2.WorkingDirectory = '{installDir.Replace("'", "''")}'
  $s2.Save()
}}
";
        RunHidden("powershell", $"-NoProfile -ExecutionPolicy Bypass -Command \"{ps.Replace("\"", "\\\"")}\"");
    }

    private static void LaunchStack(ServerInstallOptions opts, string serverDir, string webDir, string wpfDir)
    {
        Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(serverDir, "Monitoring.Server.exe"),
            WorkingDirectory = serverDir,
            UseShellExecute = true
        });
        System.Threading.Thread.Sleep(2000);
        Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(webDir, "Monitoring.Web.exe"),
            WorkingDirectory = webDir,
            Arguments = $"--urls http://0.0.0.0:{opts.WebPort}",
            UseShellExecute = true
        });
        System.Threading.Thread.Sleep(1000);
        Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(wpfDir, "Monitoring.WPF.exe"),
            WorkingDirectory = wpfDir,
            UseShellExecute = true
        });
    }

    private static void RunHidden(string fileName, string arguments)
    {
        using var p = Process.Start(new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            CreateNoWindow = true,
            UseShellExecute = false
        });
        p?.WaitForExit(15000);
    }
}
