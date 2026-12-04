using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace MarcoDrop.Desktop;

internal enum TrayState { Off, Waiting, Live }

/// <summary>
/// Notification-area entry point. Uses Shell_NotifyIcon directly (no
/// WinForms dependency) and draws a monochrome AirDrop glyph that follows
/// the taskbar's light/dark setting, with a coloured status dot.
/// </summary>
internal sealed class TrayIcon : IDisposable
{
    private const int WM_APP_TRAY = 0x8001;
    private const int NIN_SELECT = 0x400, NIN_KEYSELECT = 0x401, NIN_BALLOONUSERCLICK = 0x405, WM_CONTEXTMENU = 0x7B;
    private const int NIM_ADD = 0, NIM_MODIFY = 1, NIM_DELETE = 2, NIM_SETVERSION = 4;
    private const int NIF_MESSAGE = 1, NIF_ICON = 2, NIF_TIP = 4, NIF_INFO = 0x10, NIF_SHOWTIP = 0x80;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public int cbSize;
        public IntPtr hWnd;
        public int uID;
        public int uFlags;
        public int uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string szTip;
        public int dwState;
        public int dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szInfo;
        public int uVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string szInfoTitle;
        public int dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern bool Shell_NotifyIcon(int message, ref NotifyIconData data);
    [DllImport("user32.dll")] private static extern IntPtr CreateIconFromResourceEx(byte[] bits, int size, bool icon, int version, int cx, int cy, int flags);
    [DllImport("user32.dll")] private static extern bool DestroyIcon(IntPtr icon);
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int RegisterWindowMessage(string name);
    [DllImport("user32.dll")] private static extern bool GetCursorPos(out POINT point);
    [StructLayout(LayoutKind.Sequential)] private struct POINT { public int X, Y; }

    private readonly HwndSource source;
    private readonly int taskbarCreated = RegisterWindowMessage("TaskbarCreated");
    private IntPtr icon;
    private string tip = "MarcoDrop";
    private TrayState state = TrayState.Off;
    private bool added;

    public event Action? Activated;
    public event Action<Point>? MenuRequested;
    public event Action? BalloonClicked;

    public TrayIcon()
    {
        source = new HwndSource(new HwndSourceParameters("MarcoDropTray") { Width = 0, Height = 0, WindowStyle = 0 });
        source.AddHook(Hook);
        Theme.Changed += Refresh;
        Refresh();
    }

    public void SetState(TrayState value, string tooltip)
    {
        if (value == state && tooltip == tip && added) return;
        bool redraw = value != state;
        state = value;
        tip = tooltip.Length > 127 ? tooltip[..127] : tooltip;
        if (redraw) Refresh(); else Update(NIF_TIP | NIF_SHOWTIP);
    }

    public void ShowBalloon(string title, string text)
    {
        var data = Data(NIF_INFO);
        data.szInfoTitle = title.Length > 63 ? title[..63] : title;
        data.szInfo = text.Length > 255 ? text[..252] + "…" : text;
        data.dwInfoFlags = 0x04 | 0x20 | 0x80; // NIIF_USER | NIIF_LARGE_ICON | NIIF_RESPECT_QUIET_TIME
        data.hBalloonIcon = icon;
        Shell_NotifyIcon(NIM_MODIFY, ref data);
    }

    public void Foreground() => SetForegroundWindow(source.Handle);

    /// <summary>Cursor position in WPF device-independent units.</summary>
    public Point CursorDip()
    {
        GetCursorPos(out var p);
        var m = source.CompositionTarget?.TransformFromDevice ?? Matrix.Identity;
        return m.Transform(new Point(p.X, p.Y));
    }

    private NotifyIconData Data(int flags) => new()
    {
        cbSize = Marshal.SizeOf<NotifyIconData>(),
        hWnd = source.Handle,
        uID = 1,
        uFlags = flags,
        uCallbackMessage = WM_APP_TRAY,
        hIcon = icon,
        szTip = tip,
        szInfo = "",
        szInfoTitle = ""
    };

    private void Refresh()
    {
        var old = icon;
        icon = RenderIcon(state, Theme.TaskbarDark);
        Update(NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP);
        if (old != IntPtr.Zero) DestroyIcon(old);
    }

    private void Update(int flags)
    {
        var data = Data(added ? flags : NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP);
        if (!added)
        {
            added = Shell_NotifyIcon(NIM_ADD, ref data);
            data.uVersion = 4;
            if (added) Shell_NotifyIcon(NIM_SETVERSION, ref data);
        }
        else Shell_NotifyIcon(NIM_MODIFY, ref data);
    }

    private IntPtr Hook(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == taskbarCreated)
        {
            added = false;
            Refresh();
        }
        else if (msg == WM_APP_TRAY)
        {
            switch ((int)(lParam.ToInt64() & 0xFFFF))
            {
                case NIN_SELECT:
                case NIN_KEYSELECT:
                    Activated?.Invoke();
                    break;
                case WM_CONTEXTMENU:
                    MenuRequested?.Invoke(CursorDip());
                    break;
                case NIN_BALLOONUSERCLICK:
                    BalloonClicked?.Invoke();
                    break;
            }
            handled = true;
        }
        return IntPtr.Zero;
    }

    private static IntPtr RenderIcon(TrayState state, bool darkTaskbar)
    {
        int size = Math.Max(16, GetSystemMetrics(49)); // SM_CXSMICON, already DPI-scaled
        double s = size / 24.0;
        var ink = darkTaskbar ? Colors.White : Color.FromRgb(0x1A, 0x1A, 0x1A);
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            dc.PushTransform(new ScaleTransform(s, s));
            var pen = new Pen(new SolidColorBrush(Color.FromArgb(state == TrayState.Off ? (byte)150 : (byte)255, ink.R, ink.G, ink.B)), 2.1)
            { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            var glyph = Geometry.Parse("M6.5,22.5 A11,11 0 1 1 17.5,22.5 M8.5,19.06 A7,7 0 1 1 15.5,19.06 M10.5,15.6 A3,3 0 1 1 13.5,15.6").Clone();
            glyph.Transform = new ScaleTransform(0.92, 0.92, 12, 12);
            dc.PushTransform(new TranslateTransform(-0.5, -0.8));
            dc.DrawGeometry(null, pen, glyph);
            dc.Pop();
            if (state != TrayState.Off)
            {
                var dot = state == TrayState.Live ? Color.FromRgb(0x0A, 0x84, 0xFF) : Color.FromRgb(0xFF, 0x9F, 0x0A);
                dc.DrawEllipse(new SolidColorBrush(dot), null, new Point(19.5, 19.5), 4, 4);
            }
            dc.Pop();
        }
        var bitmap = new RenderTargetBitmap(size, size, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = new MemoryStream();
        encoder.Save(stream);
        var bytes = stream.ToArray();
        return CreateIconFromResourceEx(bytes, bytes.Length, true, 0x00030000, size, size, 0);
    }

    public void Dispose()
    {
        Theme.Changed -= Refresh;
        var data = Data(0);
        Shell_NotifyIcon(NIM_DELETE, ref data);
        if (icon != IntPtr.Zero) DestroyIcon(icon);
        source.Dispose();
    }
}
