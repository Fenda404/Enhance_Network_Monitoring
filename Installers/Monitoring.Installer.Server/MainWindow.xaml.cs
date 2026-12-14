using System;
using System.Windows;
using Microsoft.Win32;

namespace Monitoring.Installer.Server;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        var defaults = new ServerInstallOptions();
        InstallDirBox.Text = defaults.InstallDir;
        PgConnBox.Text = defaults.PostgresConnectionString;
        CaInfoText.Text = ServerInstallerCore.GetBundledCaSummary();
        ExtraSanBox.Text = ServerInstallerCore.GetDetectedSanPreview();
    }

    private void OnCertModeChanged(object sender, RoutedEventArgs e)
    {
        if (CustomPemPanel != null && CustomPemRadio != null)
            CustomPemPanel.IsEnabled = CustomPemRadio.IsChecked == true;
    }

    private void OnBrowseClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog
        {
            Title = "Select Server Install Folder",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
        };
        if (dlg.ShowDialog() == true)
            InstallDirBox.Text = System.IO.Path.Combine(dlg.FolderName, "Realtime Networking Monitoring");
    }

    private void OnBrowsePemClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select Server Certificate (.pem / .crt)",
            Filter = "PEM/CRT Certificate (*.pem;*.crt)|*.pem;*.crt|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog() == true) CustomPemBox.Text = dlg.FileName;
    }

    private void OnBrowseKeyClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select Private Key (.key / .pem)",
            Filter = "Private Key (*.key;*.pem)|*.key;*.pem|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog() == true) CustomKeyBox.Text = dlg.FileName;
    }

    private async void OnInstallClick(object sender, RoutedEventArgs e)
    {
        InstallBtn.IsEnabled = false;
        LogBox.Clear();
        Progress.Value = 0;

        try
        {
            if (!int.TryParse(HttpsPortBox.Text.Trim(), out int httpsPort) || httpsPort < 1 || httpsPort > 65535)
                throw new ArgumentException("Invalid HTTPS API port.");
            if (!int.TryParse(WebPortBox.Text.Trim(), out int webPort) || webPort < 1 || webPort > 65535)
                throw new ArgumentException("Invalid Web Dashboard port.");
            if (!int.TryParse(TcpPortBox.Text.Trim(), out int tcpPort) || tcpPort < 1 || tcpPort > 65535)
                throw new ArgumentException("Invalid Agent TCP+TLS port.");

            var opts = new ServerInstallOptions
            {
                InstallDir = InstallDirBox.Text.Trim(),
                PostgresConnectionString = PgConnBox.Text.Trim(),
                HttpsPort = httpsPort,
                WebPort = webPort,
                TcpPort = tcpPort,
                InitialAdminUsername = AdminUserBox.Text.Trim(),
                InitialAdminPassword = AdminPassBox.Password,
                EnrollmentToken = EnrollTokenBox.Text.Trim(),
                UseCustomCert = CustomPemRadio.IsChecked == true,
                CustomCertPemPath = CustomPemBox.Text.Trim(),
                CustomCertKeyPath = CustomKeyBox.Text.Trim(),
                ExtraSanEntries = ExtraSanBox.Text.Trim(),
                TrustCaAndGenerateCert = TrustCaChk.IsChecked == true,
                ExportTrustBundle = ExportTrustChk.IsChecked == true,
                ConfigureFirewall = FirewallChk.IsChecked == true,
                CreateShortcuts = ShortcutsChk.IsChecked == true,
                LaunchAfterInstall = LaunchChk.IsChecked == true
            };

            await ServerInstallerCore.RunInstallAsync(
                opts,
                msg => Dispatcher.Invoke(() =>
                {
                    LogBox.AppendText(msg + Environment.NewLine);
                    LogBox.ScrollToEnd();
                }),
                pct => Dispatcher.Invoke(() => Progress.Value = pct));

            MessageBox.Show(
                "Server Suite, Web Dashboard, WPF Console & TLS Certificates installed successfully!",
                "Setup Complete",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            Dispatcher.Invoke(() => LogBox.AppendText($"[ERROR] {ex.Message}{Environment.NewLine}"));
            MessageBox.Show($"Installation failed:\n\n{ex.Message}", "Setup Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            InstallBtn.IsEnabled = true;
        }
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
