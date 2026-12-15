using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace Monitoring.Installer.Agent;

public sealed class AgentInstallOptions
{
    public string InstallDir { get; set; } = @"C:\Program Files\Realtime Networking Monitoring Agent";
    public string ServerHost { get; set; } = "192.168.100.10";
    public int ServerPort { get; set; } = 9000;
    public string EnrollmentToken { get; set; } = "9b42c81a7e5d4f10";
    public int IntervalSeconds { get; set; } = 5;

    // TLS Certificate & Verification settings
    public bool EnableTls { get; set; } = true;
    public bool InstallCertToRootStore { get; set; } = true;
    public string CustomCaCertPath { get; set; } = "";
    public string CustomServerPublicKeyPath { get; set; } = "";
    public string TlsServerName { get; set; } = "";

    public bool RegisterAutoStartTask { get; set; } = true;
    public bool GenerateNewPrivateKey { get; set; } = true;
    public bool LaunchAfterInstall { get; set; } = true;
}

public static class AgentInstallerCore
{
    public static string GetBundledCertSummary()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            string? resName = asm.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith("payload.zip", StringComparison.OrdinalIgnoreCase));
            if (resName == null) return "Bundled CA certificate unavailable";

            using Stream? s = asm.GetManifestResourceStream(resName);
            if (s == null) return "Bundled CA stream unavailable";
            using var archive = new ZipArchive(s, ZipArchiveMode.Read);
            var entry = archive.GetEntry("certs/monitoring_ca.crt");
            if (entry == null) return "certs/monitoring_ca.crt not found in payload";
            using var es = entry.Open();
            using var ms = new MemoryStream();
            es.CopyTo(ms);
            var cert = X509CertificateLoader.LoadCertificate(ms.ToArray());
            return $"Subject: {cert.Subject}\nThumbprint: {cert.Thumbprint} | Valid until: {cert.NotAfter:yyyy-MM-dd}";
        }
        catch (Exception ex)
        {
            return $"Certificate inspect error: {ex.Message}";
        }
    }

    public static async Task RunInstallAsync(
        AgentInstallOptions opts,
        Action<string> log,
        Action<int> progress)
    {
        await Task.Run(() =>
        {
            progress(10);
            log("1/5 Stopping any running MonitoringAgent processes...");
            StopRunningAgent(log);

            progress(30);
            log($"2/5 Extracting MonitoringAgent.exe, CA Certificate & Server Public Key to: {opts.InstallDir}");
            Directory.CreateDirectory(opts.InstallDir);
            ExtractPayload(opts.InstallDir);

            progress(50);
            ApplyCustomTrustFilesIfSpecified(opts, log);

            progress(65);
            if (opts.InstallCertToRootStore)
            {
                log("3/5 Installing Trusted Server CA certificate into LocalMachine\\Root...");
                InstallRootCaCertificate(opts.InstallDir, log);
            }
            else
            {
                log("3/5 Using file-based CA verification (certs/monitoring_ca.crt)...");
            }

            progress(80);
            log("4/5 Writing production TLS config.json...");
            WriteAgentConfig(opts);
            if (opts.GenerateNewPrivateKey)
            {
                log("   Generating brand-new RSA-3072 private key (agent_private.pem) for this Agent...");
                GenerateFreshAgentPrivateKey(opts.InstallDir, log);
            }

            progress(92);
            CreateShortcuts(opts.InstallDir);
            if (opts.RegisterAutoStartTask)
            {
                log("5/5 Registering Windows Auto-Start Task...");
                RegisterScheduledTask(opts.InstallDir);
            }

            if (opts.LaunchAfterInstall)
            {
                log("Starting MonitoringAgent.exe with TLSv1.2+ enabled...");
                Process.Start(new ProcessStartInfo
                {
                    FileName = Path.Combine(opts.InstallDir, "MonitoringAgent.exe"),
                    WorkingDirectory = opts.InstallDir,
                    UseShellExecute = true
                });
            }

            progress(100);
            log("DONE! Agent installed with TLS Server authentication enabled.");
        });
    }

    private static void ApplyCustomTrustFilesIfSpecified(AgentInstallOptions opts, Action<string> log)
    {
        if (!string.IsNullOrWhiteSpace(opts.CustomCaCertPath))
        {
            if (!File.Exists(opts.CustomCaCertPath))
                throw new FileNotFoundException("Custom CA / Server certificate file not found.", opts.CustomCaCertPath);
            string destCert = Path.Combine(opts.InstallDir, "certs", "monitoring_ca.crt");
            Directory.CreateDirectory(Path.GetDirectoryName(destCert)!);
            File.Copy(opts.CustomCaCertPath, destCert, overwrite: true);
            log($"   Applied custom TLS cert: {opts.CustomCaCertPath}");
        }

        if (!string.IsNullOrWhiteSpace(opts.CustomServerPublicKeyPath))
        {
            if (!File.Exists(opts.CustomServerPublicKeyPath))
                throw new FileNotFoundException("Custom Server RSA public key not found.", opts.CustomServerPublicKeyPath);
            string destKey = Path.Combine(opts.InstallDir, "keys", "server_public.pem");
            Directory.CreateDirectory(Path.GetDirectoryName(destKey)!);
            File.Copy(opts.CustomServerPublicKeyPath, destKey, overwrite: true);
            log($"   Applied custom Server Public Key: {opts.CustomServerPublicKeyPath}");
        }
    }

    private static void StopRunningAgent(Action<string> log)
    {
        foreach (var p in Process.GetProcessesByName("MonitoringAgent"))
        {
            try
            {
                p.Kill(entireProcessTree: true);
                p.WaitForExit(3000);
                log($"   Stopped MonitoringAgent (PID {p.Id}).");
            }
            catch { }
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

    private static void InstallRootCaCertificate(string installDir, Action<string> log)
    {
        string caCrtPath = Path.Combine(installDir, "certs", "monitoring_ca.crt");
        if (!File.Exists(caCrtPath))
            throw new FileNotFoundException("CA certificate missing: certs/monitoring_ca.crt");

        var caCert = X509CertificateLoader.LoadCertificateFromFile(caCrtPath);
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        bool exists = store.Certificates.Find(X509FindType.FindByThumbprint, caCert.Thumbprint, false).Count > 0;
        if (!exists)
        {
            store.Add(caCert);
            log($"   Imported CA ({caCert.Thumbprint[..12]}...) to LocalMachine\\Root.");
        }
        else
        {
            log($"   CA ({caCert.Thumbprint[..12]}...) already trusted in LocalMachine\\Root.");
        }
    }

    private static void WriteAgentConfig(AgentInstallOptions opts)
    {
        string cfgPath = Path.Combine(opts.InstallDir, "config.json");
        var root = File.Exists(cfgPath)
            ? JsonNode.Parse(File.ReadAllText(cfgPath))!.AsObject()
            : new JsonObject();

        root["agentId"] = "AUTO";
        root["keyId"] = "AUTO";
        root["serverHost"] = opts.ServerHost.Trim();
        root["serverPort"] = opts.ServerPort;
        root["autoEnroll"] = true;
        root["enrollmentToken"] = opts.EnrollmentToken.Trim();
        root["intervalSeconds"] = Math.Max(2, opts.IntervalSeconds);
        root["heartbeatIntervalSeconds"] = 5;
        root["connectRetrySeconds"] = 5;
        root["socketTimeoutSeconds"] = 15;
        root["clockSkewSeconds"] = 300;
        root["serverPublicKeyPath"] = "keys/server_public.pem";
        root["agentPrivateKeyPath"] = "keys/agent_private.pem";
        root["useTls"] = opts.EnableTls;
        root["tlsCaFile"] = "certs/monitoring_ca.crt";
        root["tlsServerName"] = opts.TlsServerName.Trim();

        root["services"] = new JsonArray(
            new JsonObject { ["name"] = "Windows_RDP", ["host"] = "127.0.0.1", ["port"] = 3389, ["timeoutSeconds"] = 1 },
            new JsonObject { ["name"] = "Monitoring_Server_TLS", ["host"] = opts.ServerHost.Trim(), ["port"] = opts.ServerPort, ["timeoutSeconds"] = 2 },
            new JsonObject { ["name"] = "Monitoring_API_HTTPS", ["protocol"] = "https", ["url"] = $"https://{opts.ServerHost.Trim()}:7029/health", ["expectedStatusCodes"] = new JsonArray(200), ["host"] = opts.ServerHost.Trim(), ["port"] = 7029, ["timeoutSeconds"] = 2 }
        );
        root["latencyTargets"] = new JsonArray(
            new JsonObject { ["name"] = "Monitoring_API_HTTPS", ["protocol"] = "https", ["url"] = $"https://{opts.ServerHost.Trim()}:7029/health", ["expectedStatusCodes"] = new JsonArray(200), ["host"] = opts.ServerHost.Trim(), ["port"] = 7029, ["timeoutSeconds"] = 2 }
        );

        string enrolledMarker = Path.Combine(opts.InstallDir, "keys", ".enrolled");
        if (opts.GenerateNewPrivateKey)
        {
            if (File.Exists(enrolledMarker))
                File.Delete(enrolledMarker);
            string privKeyPath = Path.Combine(opts.InstallDir, "keys", "agent_private.pem");
            if (File.Exists(privKeyPath))
                File.Delete(privKeyPath);
            string offlineBuf = Path.Combine(opts.InstallDir, "buffer", "offline_metrics.json");
            if (File.Exists(offlineBuf))
                File.Delete(offlineBuf);
        }
        else if (File.Exists(enrolledMarker))
        {
            try
            {
                var prev = JsonNode.Parse(File.ReadAllText(enrolledMarker));
                string? prevHost = prev?["serverHost"]?.GetValue<string>();
                if (!string.Equals(prevHost, opts.ServerHost.Trim(), StringComparison.OrdinalIgnoreCase))
                    File.Delete(enrolledMarker);
            }
            catch { }
        }

        File.WriteAllText(cfgPath, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    }

    private static void GenerateFreshAgentPrivateKey(string installDir, Action<string> log)
    {
        string exe = Path.Combine(installDir, "MonitoringAgent.exe");
        if (!File.Exists(exe))
            throw new FileNotFoundException("MonitoringAgent.exe not found after extraction.", exe);

        using var p = Process.Start(new ProcessStartInfo
        {
            FileName = exe,
            Arguments = "--gen-key-only",
            WorkingDirectory = installDir,
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        if (p != null)
        {
            string outText = p.StandardOutput.ReadToEnd();
            string errText = p.StandardError.ReadToEnd();
            p.WaitForExit(30000);
            if (p.ExitCode != 0)
                throw new InvalidOperationException($"Failed to generate agent_private.pem (exit {p.ExitCode}): {errText} {outText}");
            foreach (string line in outText.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                log("   " + line);
        }
    }

    private static void CreateShortcuts(string installDir)
    {
        string desktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        string exe = Path.Combine(installDir, "MonitoringAgent.exe");
        string ps = $@"
$wsh = New-Object -ComObject WScript.Shell
$s = $wsh.CreateShortcut((Join-Path '{desktop.Replace("'", "''")}' 'Monitoring Agent.lnk'))
$s.TargetPath = '{exe.Replace("'", "''")}'
$s.WorkingDirectory = '{installDir.Replace("'", "''")}'
$s.Save()

$s2 = $wsh.CreateShortcut((Join-Path '{desktop.Replace("'", "''")}' 'Monitoring Agent (New Key).lnk'))
$s2.TargetPath = '{exe.Replace("'", "''")}'
$s2.Arguments = '--new-key'
$s2.WorkingDirectory = '{installDir.Replace("'", "''")}'
$s2.Save()
";
        RunHidden("powershell", $"-NoProfile -ExecutionPolicy Bypass -Command \"{ps.Replace("\"", "\\\"")}\"");
    }

    private static void RegisterScheduledTask(string installDir)
    {
        string exe = Path.Combine(installDir, "MonitoringAgent.exe");
        RunHidden("schtasks", $"/Create /TN \"RealtimeNetworkingMonitoringAgent\" /TR \"\\\"{exe}\\\"\" /SC ONSTART /RU SYSTEM /RL HIGHEST /F");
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
