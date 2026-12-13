using System;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;

namespace Monitoring.WPF.Converters
{
    public sealed class SeverityToColorConverter : IValueConverter
    {
        private static readonly SolidColorBrush CriticalBrush = CreateFrozenBrush(239, 68, 68);   // #EF4444
        private static readonly SolidColorBrush WarningBrush  = CreateFrozenBrush(245, 158, 11);  // #F59E0B
        private static readonly SolidColorBrush InfoBrush     = CreateFrozenBrush(56, 189, 248);  // #38BDF8
        private static readonly SolidColorBrush DefaultBrush  = CreateFrozenBrush(148, 163, 184); // #94A3B8

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            string severity = (value?.ToString() ?? string.Empty).Trim().ToUpperInvariant();
            return severity switch
            {
                "CRITICAL" => CriticalBrush,
                "WARNING"  => WarningBrush,
                "INFO"     => InfoBrush,
                _          => DefaultBrush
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
