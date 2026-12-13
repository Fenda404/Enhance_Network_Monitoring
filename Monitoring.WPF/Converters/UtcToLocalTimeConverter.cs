using System;
using System.Globalization;
using System.Windows.Data;

namespace Monitoring.WPF.Converters
{
    public sealed class UtcToLocalTimeConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string format = parameter as string ?? "HH:mm:ss";

            if (value is DateTimeOffset dto)
            {
                return dto.ToLocalTime().ToString(format, CultureInfo.InvariantCulture);
            }

            return "--";
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotSupportedException();
        }
    }
}
