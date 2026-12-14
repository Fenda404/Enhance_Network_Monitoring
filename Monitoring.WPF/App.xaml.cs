using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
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
                        config.AddJsonFile("appsettings.json", optional: false, reloadOnChange: true);
                        config.AddEnvironmentVariables();
                    })
                    .ConfigureLogging(logging =>
                    {
                        logging.ClearProviders();
                        logging.AddDebug();
                        logging.AddConsole();
                    })
                    .ConfigureServices((context, services) =>
                    {
                        IConfiguration configuration = context.Configuration;

                        string apiBaseUrl = configuration["Monitoring:ApiBaseUrl"] ?? "https://localhost:7029/";
                        string trustedCaPath = configuration["Monitoring:TrustedCaPath"] ?? "certs/monitoring_ca.crt";
                        int timeoutSeconds = configuration.GetValue("Monitoring:RequestTimeoutSeconds", 30);

                        services.AddSingleton(new MonitoringEndpointContext(apiBaseUrl, trustedCaPath));
                        services.AddSingleton<AuthSessionStore>();
                        services.AddTransient<BearerTokenHandler>();

                        services.AddHttpClient<MonitoringApiClient>(client =>
                        {
                            client.Timeout = TimeSpan.FromSeconds(timeoutSeconds);
                        })
                        .ConfigurePrimaryHttpMessageHandler(sp =>
                            sp.GetRequiredService<MonitoringEndpointContext>().CreateHttpHandler())
                        .AddHttpMessageHandler<BearerTokenHandler>();

                        services.AddSingleton<MonitoringHubClient>(provider =>
                        {
                            var logger = provider.GetRequiredService<ILogger<MonitoringHubClient>>();
                            var authStore = provider.GetRequiredService<AuthSessionStore>();
                            var endpointContext = provider.GetRequiredService<MonitoringEndpointContext>();

                            return new MonitoringHubClient(
                                endpointContext,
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
                await RunSessionLoopAsync();
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    $"Unable to start Realtime Networking Monitoring:\n\n{ex.Message}",
                    "Startup Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);

                Shutdown();
            }
        }

        private async Task RunSessionLoopAsync()
        {
            if (_host == null)
                return;

            while (true)
            {
                var authStore = _host.Services.GetRequiredService<AuthSessionStore>();
                var apiClient = _host.Services.GetRequiredService<MonitoringApiClient>();
                authStore.Clear();
                apiClient.SetBearerToken(string.Empty);

                var loginWindow = _host.Services.GetRequiredService<LoginWindow>();
                bool? loggedIn = loginWindow.ShowDialog();
                if (loggedIn != true)
                {
                    Shutdown();
                    return;
                }

                var mainWindow = _host.Services.GetRequiredService<MainWindow>();
                bool signOutRequested = false;
                mainWindow.SignOutRequested += () => signOutRequested = true;

                MainWindow = mainWindow;
                ShutdownMode = ShutdownMode.OnExplicitShutdown;
                mainWindow.ShowDialog();

                if (!signOutRequested)
                {
                    Shutdown();
                    return;
                }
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

        private sealed class BearerTokenHandler : DelegatingHandler
        {
            private readonly AuthSessionStore _authStore;

            public BearerTokenHandler(AuthSessionStore authStore) => _authStore = authStore;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                string? token = _authStore.Token;
                if (!string.IsNullOrWhiteSpace(token))
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                return base.SendAsync(request, cancellationToken);
            }
        }
    }
}
