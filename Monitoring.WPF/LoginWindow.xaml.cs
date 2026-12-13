using System;
using System.Windows;
using Monitoring.WPF.Services;

namespace Monitoring.WPF;

public partial class LoginWindow : Window
{
    private readonly MonitoringApiClient _apiClient;
    private readonly AuthSessionStore _authStore;

    public LoginWindow(MonitoringApiClient apiClient, AuthSessionStore authStore)
    {
        InitializeComponent();
        _apiClient = apiClient;
        _authStore = authStore;
        PasswordBox.Password = "Admin123!";
    }

    private async void OnSignInClick(object sender, RoutedEventArgs e)
    {
        ErrorText.Visibility = Visibility.Collapsed;
        SignInButton.IsEnabled = false;

        try
        {
            string username = UsernameBox.Text.Trim();
            string password = PasswordBox.Password;

            var result = await _apiClient.LoginAsync(username, password);
            _authStore.SetJwtSession(result.Token, result.Username, result.Role);
            DialogResult = true;
            Close();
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
