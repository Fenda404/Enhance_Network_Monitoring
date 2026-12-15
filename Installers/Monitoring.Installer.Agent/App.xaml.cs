using System;
using System.IO;
using System.Windows;

namespace Monitoring.Installer.Agent;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var args = e.Args;
        bool silent = Array.Exists(args, a => a.Equals("--silent", StringComparison.OrdinalIgnoreCase) || a.Equals("/S", StringComparison.OrdinalIgnoreCase));
        if (silent)
        {
            var opts = new AgentInstallOptions
            {
                LaunchAfterInstall = !Array.Exists(args, a => a.Equals("--no-launch", StringComparison.OrdinalIgnoreCase)),
                RegisterAutoStartTask = !Array.Exists(args, a => a.Equals("--no-task", StringComparison.OrdinalIgnoreCase)),
                GenerateNewPrivateKey = !Array.Exists(args, a => a.Equals("--keep-key", StringComparison.OrdinalIgnoreCase))
            };
            for (int i = 0; i < args.Length - 1; i++)
            {
                switch (args[i].ToLowerInvariant())
                {
                    case "--install-dir": opts.InstallDir = args[i + 1]; break;
                    case "--server-host": opts.ServerHost = args[i + 1]; break;
                    case "--server-port": if (int.TryParse(args[i + 1], out int sp)) opts.ServerPort = sp; break;
                    case "--token": opts.EnrollmentToken = args[i + 1]; break;
                    case "--interval": if (int.TryParse(args[i + 1], out int iv)) opts.IntervalSeconds = iv; break;
                    case "--tls-server-name": opts.TlsServerName = args[i + 1]; break;
                    case "--ca-cert": opts.CustomCaCertPath = args[i + 1]; break;
                    case "--pub-key": opts.CustomServerPublicKeyPath = args[i + 1]; break;
                }
            }
            string logPath = Path.Combine(Path.GetTempPath(), "RNM_AgentSetup.log");
            try
            {
                File.WriteAllText(logPath, "Starting silent Agent installation...\r\n");
                await AgentInstallerCore.RunInstallAsync(
                    opts,
                    m => File.AppendAllText(logPath, m + Environment.NewLine),
                    _ => { });
                Shutdown(0);
            }
            catch (Exception ex)
            {
                File.AppendAllText(logPath, "ERROR: " + ex + Environment.NewLine);
                Shutdown(1);
            }
            return;
        }

        var win = new MainWindow();
        MainWindow = win;
        win.Show();
    }
}
