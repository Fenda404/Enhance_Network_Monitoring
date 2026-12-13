using System;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;

namespace Monitoring.WPF.Converters
{
    /// <summary>
    /// Converts a percentage (0..100) into a WPF StrokeDashArray for a 270-degree circular arc gauge.
    /// Ellipse Width/Height = 128, StrokeThickness = 11 => Centerline Diameter = 117.
    /// Circumference in stroke units = PI * 117 / 11 = 33.41506 => 270 deg = 25.0613 units.
    /// </summary>
    public sealed class PercentToArcDashConverter : IValueConverter
    {
        private const double FullArcUnits = 25.0613;

        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            double percent = value is double d ? Math.Clamp(d, 0.0, 100.0) : 0.0;
            double filled = (percent / 100.0) * FullArcUnits;
            return new DoubleCollection { filled, 100.0 };
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotSupportedException();
        }
    }
}
