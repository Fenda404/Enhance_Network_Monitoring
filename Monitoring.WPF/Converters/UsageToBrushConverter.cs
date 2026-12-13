using System;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;

namespace Monitoring.WPF.Converters
{
    public sealed class UsageToBrushConverter : IValueConverter
    {
        private static readonly SolidColorBrush NormalBrush   = CreateFrozenBrush(16, 185, 129);  // #10B981
        private static readonly SolidColorBrush WarningBrush  = CreateFrozenBrush(245, 158, 11);  // #F59E0B
        private static readonly SolidColorBrush CriticalBrush = CreateFrozenBrush(239, 68, 68);   // #EF4444

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            double usage = value is double d ? d : 0.0;
            bool isDisk = string.Equals(parameter?.ToString(), "DISK", StringComparison.OrdinalIgnoreCase);

            double warningThreshold = isDisk ? 85.0 : 90.0;
            double criticalThreshold = 95.0;

            if (usage >= criticalThreshold)
                return CriticalBrush;
            if (usage >= warningThreshold)
                return WarningBrush;
            return NormalBrush;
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
