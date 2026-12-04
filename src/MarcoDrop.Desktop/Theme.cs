using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace MarcoDrop.Desktop;

/// <summary>
/// System-following light/dark palette modelled on Apple's semantic colours.
/// Every control style resolves colours through DynamicResource, so a theme
/// switch in Windows Settings re-tints the whole UI live.
/// </summary>
internal static class Theme
{
    public static bool IsDark { get; private set; } = true;
    public static bool Acrylic { get; private set; }
    public static bool TaskbarDark { get; private set; } = true;
    public static event Action? Changed;

    private static ResourceDictionary? current;

    public static void Initialize()
    {
        Apply();
        SystemEvents.UserPreferenceChanged += OnPreferenceChanged;
        Application.Current.Exit += (_, _) => SystemEvents.UserPreferenceChanged -= OnPreferenceChanged;
    }

    private static void OnPreferenceChanged(object? sender, UserPreferenceChangedEventArgs e)
    {
        if (e.Category is UserPreferenceCategory.General or UserPreferenceCategory.VisualStyle or UserPreferenceCategory.Color
            && Application.Current?.Dispatcher is { HasShutdownStarted: false } dispatcher)
            dispatcher.InvokeAsync(Apply);
    }

    /// <summary>Test hook: force a palette without touching the registry.</summary>
    internal static void Force(bool dark, bool acrylic)
    {
        IsDark = dark;
        Acrylic = acrylic;
        Build();
    }

    private static int? ReadPersonalize(string name)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue(name) as int?;
        }
        catch { return null; }
    }

    private static void Apply()
    {
        IsDark = ReadPersonalize("AppsUseLightTheme") == 0;
        TaskbarDark = ReadPersonalize("SystemUsesLightTheme") != 1;
        Acrylic = Environment.OSVersion.Version.Build >= 22621 && ReadPersonalize("EnableTransparency") != 0;
        Build();
    }

    private static void Build()
    {
        bool d = IsDark;
        var r = new ResourceDictionary();
        void Brush(string key, uint dark, uint light)
        {
            var color = Argb(d ? dark : light);
            r[key + "Color"] = color;
            var brush = new SolidColorBrush(color);
            brush.Freeze();
            r[key] = brush;
        }
        Brush("WindowBackground", Acrylic ? 0x00000000 : 0xFF1C1C1E, Acrylic ? 0x00000000 : 0xFFF2F2F7);
        Brush("MaterialTint", Acrylic ? 0x8C1C1C1E : 0x00000000, Acrylic ? 0x99F4F4F6 : 0x00000000);
        Brush("CardFill", Acrylic ? 0x14FFFFFF : 0xFF2C2C2E, Acrylic ? 0xB8FFFFFF : 0xFFFFFFFF);
        Brush("CardStroke", 0x14FFFFFF, 0x0F000000);
        Brush("Label", 0xFFF5F5F7, 0xFF1D1D1F);
        Brush("Secondary", 0xFFA1A1A6, 0xFF6E6E73);
        Brush("Tertiary", 0xFF6E6E73, 0xFFA1A1A6);
        Brush("Separator", 0x1CFFFFFF, 0x17000000);
        Brush("Fill", 0x1AFFFFFF, 0x0F000000);
        Brush("FillStrong", 0x29FFFFFF, 0x1A000000);
        Brush("HoverOverlay", 0x12FFFFFF, 0x0B000000);
        Brush("Accent", 0xFF0A84FF, 0xFF007AFF);
        Brush("AccentSoft", 0x2E0A84FF, 0x1A007AFF);
        Brush("AccentText", 0xFF4EA4FF, 0xFF0068DA);
        Brush("Green", 0xFF30D158, 0xFF34C759);
        Brush("Orange", 0xFFFF9F0A, 0xFFFF9500);
        Brush("Red", 0xFFFF453A, 0xFFFF3B30);
        Brush("SwitchOff", 0xFF48484C, 0xFFE3E3E6);
        Brush("Menu", 0xFF2C2C2E, 0xFFFAFAFA);
        Brush("MenuStroke", 0x29FFFFFF, 0x1F000000);
        Brush("Thumb", 0x47FFFFFF, 0x47000000);
        Brush("DropFill", 0x1F0A84FF, 0x14007AFF);
        Brush("SuccessBack", 0x2430D158, 0x1A34C759);
        Brush("SuccessText", 0xFF5EE07E, 0xFF1F8A3A);
        Brush("WarningBack", 0x24FF9F0A, 0x1FFF9500);
        Brush("WarningText", 0xFFFFC266, 0xFF9A5A00);

        var dictionaries = Application.Current.Resources.MergedDictionaries;
        int currentIndex = current is null ? -1 : dictionaries.IndexOf(current);
        if (currentIndex >= 0)
            dictionaries[currentIndex] = r;
        else
            dictionaries.Insert(0, r);
        current = r;

        foreach (Window window in Application.Current.Windows) Backdrop.Refresh(window);
        Changed?.Invoke();
    }

    public static Color Argb(uint v) => Color.FromArgb((byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v);
}

/// <summary>
/// Windows 11 acrylic material, rounded corners and dark caption handling.
/// Falls back silently to a solid themed background where unavailable.
/// </summary>
internal static class Backdrop
{
    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
    [DllImport("dwmapi.dll")] private static extern int DwmExtendFrameIntoClientArea(IntPtr hwnd, ref Margins margins);
    [StructLayout(LayoutKind.Sequential)] private struct Margins { public int L, R, T, B; }

    public static void Attach(Window window)
    {
        window.SourceInitialized += (_, _) => Refresh(window);
    }

    public static void Refresh(Window window)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;
        try
        {
            int round = 2;
            DwmSetWindowAttribute(hwnd, 33, ref round, sizeof(int));
            int dark = Theme.IsDark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));
            var target = HwndSource.FromHwnd(hwnd)?.CompositionTarget;
            var solidBackground = Theme.Argb(Theme.IsDark ? 0xFF1C1C1E : 0xFFF2F2F7);
            if (Theme.Acrylic)
            {
                var margins = new Margins { L = -1, R = -1, T = -1, B = -1 };
                DwmExtendFrameIntoClientArea(hwnd, ref margins);
                int type = 3; // DWMSBT_TRANSIENTWINDOW (acrylic)
                int result = DwmSetWindowAttribute(hwnd, 38, ref type, sizeof(int));
                if (target is not null) target.BackgroundColor = result >= 0 ? Colors.Transparent : solidBackground;
            }
            else
            {
                int none = 1; // DWMSBT_NONE
                DwmSetWindowAttribute(hwnd, 38, ref none, sizeof(int));
                if (target is not null) target.BackgroundColor = solidBackground;
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { }
    }
}

/// <summary>Attached layout helpers used by control templates.</summary>
public static class Ui
{
    public static readonly DependencyProperty CornerRadiusProperty = DependencyProperty.RegisterAttached(
        "CornerRadius", typeof(CornerRadius), typeof(Ui), new FrameworkPropertyMetadata(new CornerRadius(8)));
    public static CornerRadius GetCornerRadius(DependencyObject d) => (CornerRadius)d.GetValue(CornerRadiusProperty);
    public static void SetCornerRadius(DependencyObject d, CornerRadius v) => d.SetValue(CornerRadiusProperty, v);

    /// <summary>Glyph geometry for icon-bearing buttons and rows.</summary>
    public static readonly DependencyProperty IconProperty = DependencyProperty.RegisterAttached(
        "Icon", typeof(Geometry), typeof(Ui), new FrameworkPropertyMetadata(null));
    public static Geometry? GetIcon(DependencyObject d) => (Geometry?)d.GetValue(IconProperty);
    public static void SetIcon(DependencyObject d, Geometry? v) => d.SetValue(IconProperty, v);
}
