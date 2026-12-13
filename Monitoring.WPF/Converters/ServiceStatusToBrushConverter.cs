using System;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;

namespace Monitoring.WPF.Converters
{
    public sealed class ServiceStatusToBrushConverter : IValueConverter
    {
        private static readonly SolidColorBrush UpBrush      = CreateFrozenBrush(16, 185, 129);  // #10B981
        private static readonly SolidColorBrush DownBrush    = CreateFrozenBrush(239, 68, 68);   // #EF4444
        private static readonly SolidColorBrush UnknownBrush = CreateFrozenBrush(245, 158, 11);  // #F59E0B

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string status = (value?.ToString() ?? string.Empty).Trim().ToUpperInvariant();
            return status switch
            {
                "UP"   => UpBrush,
                "DOWN" => DownBrush,
                _      => UnknownBrush
            };
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotSupportedException();
        }

        private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
            brush.Freeze();
            return brush;
        }
    }
}
