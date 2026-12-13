using System;
using System.Globalization;
using System.Windows.Data;

namespace Monitoring.WPF.Converters
{
    public sealed class BooleanToStatusConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            bool isOnline = value is bool flag && flag;
            return isOnline ? "ONLINE" : "OFFLINE";
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotSupportedException();
        }
    }
}
