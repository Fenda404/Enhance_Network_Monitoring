using System;
using System.IO;
using System.Windows;

namespace Monitoring.Installer.Server;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var args = e.Args;
        bool silent = Array.Exists(args, a => a.Equals("--silent", StringComparison.OrdinalIgnoreCase) || a.Equals("/S", StringComparison.OrdinalIgnoreCase));
        if (silent)
        {
            var opts = new ServerInstallOptions
            {
                LaunchAfterInstall = !Array.Exists(args, a => a.Equals("--no-launch", StringComparison.OrdinalIgnoreCase))
            };
            for (int i = 0; i < args.Length - 1; i++)
            {
                switch (args[i].ToLowerInvariant())
                {
                    case "--install-dir": opts.InstallDir = args[i + 1]; break;
                    case "--pg-conn": opts.PostgresConnectionString = args[i + 1]; break;
                    case "--https-port": if (int.TryParse(args[i + 1], out int hp)) opts.HttpsPort = hp; break;
                    case "--web-port": if (int.TryParse(args[i + 1], out int wp)) opts.WebPort = wp; break;
                    case "--tcp-port": if (int.TryParse(args[i + 1], out int tp)) opts.TcpPort = tp; break;
                    case "--admin-pass": opts.InitialAdminPassword = args[i + 1]; break;
                    case "--token": opts.EnrollmentToken = args[i + 1]; break;
                    case "--extra-san": opts.ExtraSanEntries = args[i + 1]; break;
                    case "--cert-pem": opts.CustomCertPemPath = args[i + 1]; opts.UseCustomCert = true; break;
                    case "--cert-key": opts.CustomCertKeyPath = args[i + 1]; opts.UseCustomCert = true; break;
                }
            }
            string logPath = Path.Combine(Path.GetTempPath(), "RNM_ServerSetup.log");
            try
            {
                File.WriteAllText(logPath, "Starting silent Server installation...\r\n");
                await ServerInstallerCore.RunInstallAsync(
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
