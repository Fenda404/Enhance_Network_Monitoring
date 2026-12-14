using System;
using System.Windows;
using Monitoring.WPF.ViewModels;

namespace Monitoring.WPF
{
    /// <summary>
    /// Interaction logic for MainWindow.xaml
    /// </summary>
    public partial class MainWindow : Window
    {
        private readonly MainViewModel _viewModel;

        public event Action? SignOutRequested;

        public MainWindow(MainViewModel viewModel)
        {
            InitializeComponent();

            _viewModel = viewModel;
            DataContext = _viewModel;

            Loaded += MainWindow_Loaded;
            Closed += MainWindow_Closed;
        }

        private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
        {
            await _viewModel.InitializeAsync();
        }

        private async void RefreshButton_Click(object sender, RoutedEventArgs e)
        {
            await _viewModel.RefreshDashboardAsync();
        }

        private async void SignOutButton_Click(object sender, RoutedEventArgs e)
        {
            await _viewModel.SignOutAsync();
            SignOutRequested?.Invoke();
            Close();
        }

        private void MainWindow_Closed(object? sender, EventArgs e)
        {
            _viewModel.Cleanup();
        }
    }
}
