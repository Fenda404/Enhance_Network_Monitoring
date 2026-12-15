using System;
using System.Windows;
using Microsoft.Win32;

namespace Monitoring.Installer.Agent;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        var defaults = new AgentInstallOptions();
        InstallDirBox.Text = defaults.InstallDir;
        BundledCaInfoText.Text = AgentInstallerCore.GetBundledCertSummary();
    }

    private void OnCertSourceChanged(object sender, RoutedEventArgs e)
    {
        if (CustomCertPanel != null && CustomCertRadio != null)
            CustomCertPanel.IsEnabled = CustomCertRadio.IsChecked == true;
    }

    private void OnBrowseClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog
        {
            Title = "Select Agent Install Folder",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
        };
        if (dlg.ShowDialog() == true)
            InstallDirBox.Text = System.IO.Path.Combine(dlg.FolderName, "Realtime Networking Monitoring Agent");
    }

    private void OnBrowseCustomCaClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select Server / CA Certificate (.pem / .crt)",
            Filter = "Certificate (*.pem;*.crt)|*.pem;*.crt|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog() == true) CustomCaBox.Text = dlg.FileName;
    }

    private void OnBrowseCustomPubKeyClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select Server RSA Public Key (server_public.pem)",
            Filter = "PEM Public Key (*.pem)|*.pem|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog() == true) CustomPubKeyBox.Text = dlg.FileName;
    }

    private async void OnInstallClick(object sender, RoutedEventArgs e)
    {
        InstallBtn.IsEnabled = false;
        LogBox.Clear();
        Progress.Value = 0;

        try
        {
            if (string.IsNullOrWhiteSpace(ServerHostBox.Text))
                throw new ArgumentException("Monitoring Server IP / Hostname is required.");
            if (!int.TryParse(ServerPortBox.Text.Trim(), out int port) || port < 1 || port > 65535)
                throw new ArgumentException("Invalid TCP+TLS port.");
            if (!int.TryParse(IntervalBox.Text.Trim(), out int interval) || interval < 2)
                throw new ArgumentException("Interval must be >= 2 seconds.");

            var opts = new AgentInstallOptions
            {
                InstallDir = InstallDirBox.Text.Trim(),
                ServerHost = ServerHostBox.Text.Trim(),
                ServerPort = port,
                EnrollmentToken = TokenBox.Text.Trim(),
                IntervalSeconds = interval,
                EnableTls = TlsEnabledChk.IsChecked == true,
                InstallCertToRootStore = InstallStoreChk.IsChecked == true,
                CustomCaCertPath = CustomCertRadio.IsChecked == true ? CustomCaBox.Text.Trim() : string.Empty,
                CustomServerPublicKeyPath = CustomCertRadio.IsChecked == true ? CustomPubKeyBox.Text.Trim() : string.Empty,
                TlsServerName = TlsNameBox.Text.Trim(),
                RegisterAutoStartTask = AutoStartChk.IsChecked == true,
                GenerateNewPrivateKey = NewKeyChk.IsChecked == true,
                LaunchAfterInstall = LaunchChk.IsChecked == true
            };

            await AgentInstallerCore.RunInstallAsync(
                opts,
                msg => Dispatcher.Invoke(() =>
                {
                    LogBox.AppendText(msg + Environment.NewLine);
                    LogBox.ScrollToEnd();
                }),
                pct => Dispatcher.Invoke(() => Progress.Value = pct));

            MessageBox.Show(
                "Monitoring Agent & Server TLS CA Certificate installed successfully!",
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
