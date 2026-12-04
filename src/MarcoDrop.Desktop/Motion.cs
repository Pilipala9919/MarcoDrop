using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Controls;

namespace MarcoDrop.Desktop;

/// <summary>
/// Small, consistent motion vocabulary. Every transition uses the same
/// ease-out curve and a narrow band of durations so the UI feels continuous:
/// content never pops in, it settles in from a few pixels away.
/// </summary>
internal static class Motion
{
    public static readonly IEasingFunction EaseOut = Freeze(new CubicEase { EasingMode = EasingMode.EaseOut });
    public static readonly IEasingFunction EaseInOut = Freeze(new SineEase { EasingMode = EasingMode.EaseInOut });

    private static IEasingFunction Freeze(EasingFunctionBase ease)
    {
        ease.Freeze();
        return ease;
    }

    public static void To(IAnimatable target, DependencyProperty property, double to, double ms,
        double? from = null, double delayMs = 0, IEasingFunction? ease = null, Action? completed = null)
    {
        var animation = new DoubleAnimation
        {
            To = to,
            Duration = TimeSpan.FromMilliseconds(ms),
            BeginTime = TimeSpan.FromMilliseconds(delayMs),
            EasingFunction = ease ?? EaseOut
        };
        if (from is double start) animation.From = start;
        if (completed is not null) animation.Completed += (_, _) => completed();
        target.BeginAnimation(property, animation);
    }

    public static void Tint(SolidColorBrush brush, Color to, double ms = 320) =>
        brush.BeginAnimation(SolidColorBrush.ColorProperty,
            new ColorAnimation(to, TimeSpan.FromMilliseconds(ms)) { EasingFunction = EaseOut });

    public static TranslateTransform Shift(UIElement element)
    {
        if (element.RenderTransform is TranslateTransform { IsFrozen: false } existing) return existing;
        var shift = new TranslateTransform();
        element.RenderTransform = shift;
        return shift;
    }

    /// <summary>Fade and rise into place, optionally staggered.</summary>
    public static void Enter(UIElement element, double rise = 10, double delayMs = 0, double ms = 360)
    {
        element.Opacity = 0;
        To(element, UIElement.OpacityProperty, 1, ms * 0.75, from: 0, delayMs: delayMs);
        To(Shift(element), TranslateTransform.YProperty, 0, ms, from: rise, delayMs: delayMs);
    }

    /// <summary>
    /// Replace text immediately (so automation and screen readers see the new
    /// value at once) and let the new value settle in visually.
    /// </summary>
    public static void SwapText(TextBlock block, string text, double rise = 4)
    {
        if (block.Text == text) return;
        block.Text = text;
        if (!block.IsLoaded) return;
        To(block, UIElement.OpacityProperty, 1, 220, from: 0.15);
        To(Shift(block), TranslateTransform.YProperty, 0, 280, from: rise);
    }

    /// <summary>Animate a progress bar towards a value instead of jumping.</summary>
    public static void Progress(System.Windows.Controls.Primitives.RangeBase bar, double value)
    {
        To(bar, System.Windows.Controls.Primitives.RangeBase.ValueProperty, value, 260, ease: EaseOut);
    }

    public static void ResetProgress(System.Windows.Controls.Primitives.RangeBase bar)
    {
        bar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null);
        bar.Value = 0;
    }
}

/// <summary>
/// Circular progress (0–100) drawn around an avatar, as AirDrop does for
/// the recipient being sent to. Value changes are animated by the caller.
/// </summary>
public sealed class ProgressRing : FrameworkElement
{
    public static readonly DependencyProperty ValueProperty = DependencyProperty.Register(
        nameof(Value), typeof(double), typeof(ProgressRing),
        new FrameworkPropertyMetadata(0d, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty StrokeProperty = DependencyProperty.Register(
        nameof(Stroke), typeof(Brush), typeof(ProgressRing),
        new FrameworkPropertyMetadata(Brushes.DodgerBlue, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty TrackProperty = DependencyProperty.Register(
        nameof(Track), typeof(Brush), typeof(ProgressRing),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty ThicknessProperty = DependencyProperty.Register(
        nameof(Thickness), typeof(double), typeof(ProgressRing),
        new FrameworkPropertyMetadata(3d, FrameworkPropertyMetadataOptions.AffectsRender));

    public double Value { get => (double)GetValue(ValueProperty); set => SetValue(ValueProperty, value); }
    public Brush Stroke { get => (Brush)GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }
    public Brush? Track { get => (Brush?)GetValue(TrackProperty); set => SetValue(TrackProperty, value); }
    public double Thickness { get => (double)GetValue(ThicknessProperty); set => SetValue(ThicknessProperty, value); }

    protected override void OnRender(DrawingContext dc)
    {
        double r = Math.Min(ActualWidth, ActualHeight) / 2 - Thickness / 2;
        if (r <= 0) return;
        var c = new Point(ActualWidth / 2, ActualHeight / 2);
        if (Track is not null) dc.DrawEllipse(null, new Pen(Track, Thickness), c, r, r);
        double v = Math.Clamp(Value, 0, 100) / 100;
        if (v <= 0) return;
        var pen = new Pen(Stroke, Thickness) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
        if (v >= 0.999) { dc.DrawEllipse(null, pen, c, r, r); return; }
        double a = v * 2 * Math.PI;
        var start = new Point(c.X, c.Y - r);
        var end = new Point(c.X + r * Math.Sin(a), c.Y - r * Math.Cos(a));
        var g = new StreamGeometry();
        using (var ctx = g.Open())
        {
            ctx.BeginFigure(start, false, false);
            ctx.ArcTo(end, new Size(r, r), 0, v > 0.5, SweepDirection.Clockwise, true, false);
        }
        g.Freeze();
        dc.DrawGeometry(null, pen, g);
    }
}

/// <summary>
/// Attached property that decodes a small image thumbnail off the UI thread
/// and fades it in. Non-image files and decode failures simply show nothing,
/// leaving the file-type tile underneath visible.
/// </summary>
internal static class Thumbnail
{
    private static readonly HashSet<string> ImageExtensions = new(StringComparer.OrdinalIgnoreCase)
    { ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tif", ".tiff", ".heic", ".heif", ".webp" };
    private static readonly SemaphoreSlim DecodeSlots = new(2);

    public static readonly DependencyProperty PathProperty = DependencyProperty.RegisterAttached(
        "Path", typeof(string), typeof(Thumbnail), new PropertyMetadata(null, OnPathChanged));

    public static string? GetPath(DependencyObject element) => (string?)element.GetValue(PathProperty);
    public static void SetPath(DependencyObject element, string? value) => element.SetValue(PathProperty, value);

    private static async void OnPathChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not Image image) return;
        image.Source = null;
        if (e.NewValue is not string path || !ImageExtensions.Contains(System.IO.Path.GetExtension(path))) return;

        await DecodeSlots.WaitAsync();
        ImageSource? source;
        try
        {
            if (GetPath(image) != path) return;
            source = await Task.Run(() => Decode(path));
        }
        finally
        {
            DecodeSlots.Release();
        }
        if (source is null || GetPath(image) != path) return;
        image.Source = source;
        Motion.To(image, UIElement.OpacityProperty, 1, 220, from: 0);
    }

    private static ImageSource? Decode(string path)
    {
        try
        {
            using var stream = DailyUserFiles.Context.Run(() => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            if (stream.Length > 80L * 1024 * 1024) return null;
            var bitmap = new BitmapImage();
            bitmap.BeginInit();
            bitmap.CacheOption = BitmapCacheOption.OnLoad;
            bitmap.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
            bitmap.DecodePixelWidth = 96;
            bitmap.StreamSource = stream;
            bitmap.EndInit();
            bitmap.Freeze();
            return bitmap;
        }
        catch
        {
            return null;
        }
    }
}
