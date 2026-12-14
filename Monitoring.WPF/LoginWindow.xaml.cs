using System;
using System.Net.Http;
using System.Windows;
using Monitoring.WPF.Services;

namespace Monitoring.WPF;

public partial class LoginWindow : Window
{
    private readonly MonitoringApiClient _apiClient;
    private readonly MonitoringEndpointContext _endpointContext;
    private readonly AuthSessionStore _authStore;

    public LoginWindow(
        MonitoringApiClient apiClient,
        MonitoringEndpointContext endpointContext,
        AuthSessionStore authStore)
    {
        InitializeComponent();
        _apiClient = apiClient;
        _endpointContext = endpointContext;
        _authStore = authStore;

        ServerUrlBox.Text = _endpointContext.BaseUri.ToString().TrimEnd('/');
        UsernameBox.Text = string.Empty;
        PasswordBox.Password = string.Empty;
        UsernameBox.Focus();
    }

    private async void OnSignInClick(object sender, RoutedEventArgs e)
    {
        ErrorText.Visibility = Visibility.Collapsed;
        SignInButton.IsEnabled = false;

        try
        {
            string rawServer = ServerUrlBox.Text.Trim();
            string username = UsernameBox.Text.Trim();
            string password = PasswordBox.Password;

            if (string.IsNullOrWhiteSpace(rawServer))
                throw new ArgumentException("Please enter Server URL (e.g. https://localhost:7029).");
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("Please enter both Username and Password.");

            _endpointContext.UpdateServerUrl(rawServer);
            ServerUrlBox.Text = _endpointContext.BaseUri.ToString().TrimEnd('/');

            var result = await _apiClient.LoginAsync(username, password);
            _authStore.SetJwtSession(result.Token, result.Username, result.Role);
            DialogResult = true;
            Close();
        }
        catch (HttpRequestException ex)
        {
            ErrorText.Text = $"Cannot connect to {_endpointContext.BaseUri.Authority}: {ex.Message}";
            ErrorText.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            ErrorText.Text = ex.Message;
            ErrorText.Visibility = Visibility.Visible;
        }
        finally
        {
            SignInButton.IsEnabled = true;
        }
    }
}
