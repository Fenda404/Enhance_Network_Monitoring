using System;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Windows.Input;

namespace Monitoring.WPF.Commands
{
    public sealed class AsyncRelayCommand : ICommand
    {
        private readonly Func<object?, Task> _executeAsync;
        private readonly Predicate<object?>? _canExecute;
        private readonly Action<Exception>? _onException;

        private bool _isRunning;

        public AsyncRelayCommand(
            Func<Task> executeAsync,
            Func<bool>? canExecute = null,
            Action<Exception>? onException = null)
        {
            ArgumentNullException.ThrowIfNull(executeAsync);

            _executeAsync = _ => executeAsync();
            _canExecute = canExecute != null ? _ => canExecute() : null;
            _onException = onException;
        }

        public AsyncRelayCommand(
            Func<object?, Task> executeAsync,
            Predicate<object?>? canExecute = null,
            Action<Exception>? onException = null)
        {
            ArgumentNullException.ThrowIfNull(executeAsync);

            _executeAsync = executeAsync;
            _canExecute = canExecute;
            _onException = onException;
        }

        public event EventHandler? CanExecuteChanged;

        public event EventHandler<Exception>? ExecutionFailed;

        public bool IsRunning => _isRunning;

        public bool CanExecute(object? parameter)
        {
            return !_isRunning &&
                   (_canExecute?.Invoke(parameter) ?? true);
        }

        public async void Execute(object? parameter)
        {
            if (!CanExecute(parameter))
                return;

            _isRunning = true;
            RaiseCanExecuteChanged();

            try
            {
                await _executeAsync(parameter);
            }
            catch (Exception ex)
            {
                if (_onException != null)
                {
                    _onException(ex);
                }
                else if (ExecutionFailed != null)
                {
                    ExecutionFailed.Invoke(this, ex);
                }
                else
                {
                    Debug.WriteLine($"Async command failed: {ex}");
                }
            }
            finally
            {
                _isRunning = false;
                RaiseCanExecuteChanged();
            }
        }

        public void RaiseCanExecuteChanged()
        {
            CanExecuteChanged?.Invoke(this, EventArgs.Empty);
        }
    }
}
