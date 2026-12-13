
using System;
using System.Windows;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Monitoring.WPF.Services;
using Monitoring.WPF.ViewModels;


namespace Monitoring.WPF
{
    public partial class App : Application
    {
        private IHost? _host;

        protected override async void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            try
            {
                _host = Host.CreateDefaultBuilder()
                    .ConfigureAppConfiguration((context, config) =>
                    {
                        config.SetBasePath(AppContext.BaseDirectory);

                        config.AddJsonFile(
                            "appsettings.json",
                            optional: false,
                            reloadOnChange: true);
                        config.AddEnvironmentVariables();
                    })
                    .ConfigureLogging(logging =>
                    {
                        // Avoid EventLogLoggerProvider on Windows (can throw PlatformNotSupportedException).
                        logging.ClearProviders();
                        logging.AddDebug();
                        logging.AddConsole();
                    })
                    .ConfigureServices((context, services) =>
                    {
                        IConfiguration configuration = context.Configuration;

                        string apiBaseUrl =
                            configuration["Monitoring:ApiBaseUrl"]
                            ?? throw new InvalidOperationException(
                                "Missing Monitoring:ApiBaseUrl configuration.");

                        string hubUrl =
                            configuration["Monitoring:HubUrl"]
                            ?? throw new InvalidOperationException(
                                "Missing Monitoring:HubUrl configuration.");

                        int timeoutSeconds =
                            configuration.GetValue<int>(
                                "Monitoring:RequestTimeoutSeconds", 30);
                        string apiKey = configuration["Monitoring:ApiKey"] ?? string.Empty;

                        services.AddSingleton<AuthSessionStore>();

                        // HTTP API Client
                        services.AddHttpClient<MonitoringApiClient>(client =>
                        {
                            client.BaseAddress = new Uri(apiBaseUrl);
                            client.Timeout = TimeSpan.FromSeconds(timeoutSeconds);
                            if (!string.IsNullOrWhiteSpace(apiKey))
                            {
                                client.DefaultRequestHeaders.Authorization =
                                    new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiKey);
                            }
                        });

                        // SignalR Client (uses Authorization Bearer header via AuthSessionStore)
                        services.AddSingleton<MonitoringHubClient>(provider =>
                        {
                            var logger = provider.GetRequiredService<
                                Microsoft.Extensions.Logging.ILogger<MonitoringHubClient>>();
                            var authStore = provider.GetRequiredService<AuthSessionStore>();

                            return new MonitoringHubClient(
                                new Uri(hubUrl),
                                () => authStore.Token,
                                logger);
                        });
                        services.AddTransient<LoginWindow>();
                        services.AddTransient<MainViewModel>();
                        services.AddTransient<MainWindow>();
                    })
                    .Build();

                await _host.StartAsync();

                ShutdownMode = ShutdownMode.OnExplicitShutdown;
                var loginWindow = _host.Services.GetRequiredService<LoginWindow>();
                bool? loggedIn = loginWindow.ShowDialog();
                if (loggedIn != true)
                {
                    Shutdown();
                    return;
                }

                var mainWindow = _host.Services
                    .GetRequiredService<MainWindow>();

                MainWindow = mainWindow;
                ShutdownMode = ShutdownMode.OnMainWindowClose;
                mainWindow.Show();
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    $"Unable to start Monitoring Dashboard:\n\n{ex.Message}",
                    "Startup Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);

                Shutdown();
            }
        }

        protected override async void OnExit(ExitEventArgs e)
        {
            if (_host != null)
            {
                await _host.StopAsync();
                if (_host is IAsyncDisposable asyncDisposable)
                    await asyncDisposable.DisposeAsync();
                else
                    _host.Dispose();
            }

            base.OnExit(e);
        }
    }
}
