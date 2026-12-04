using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace MarcoDrop.Desktop;

/// <summary>
/// Flyout behaviour of the main panel: it lives above the notification
/// area, slides in from the tray, tucks itself away when focus leaves
/// (unless pinned), and can be dragged off to become a small floating window.
/// </summary>
public partial class MainWindow
{
    private bool _pinned, _suppressAutoHide, _userMoved, _onSettings, _stillRunningShown;
    private bool _dropVisible, _hiding;
    private Point? _headerPress;
    private int _dropVersion, _showVersion;
    private DateTime _lastAutoHide;
    private ReceiverLook? _look;
    private readonly GradientStop _coreTop = new(Color.FromRgb(0x5A, 0x5A, 0x5E), 0);
    private readonly GradientStop _coreBottom = new(Color.FromRgb(0x48, 0x48, 0x4A), 1);
    private const double Gap = 12;

    internal event Action<TrayState, string>? TrayStateChanged;
    internal event Action<string, string>? Notify;

    private enum ReceiverLook { Off, Busy, Waiting, Live, Failed }

    private void InitializePanel()
    {
        BadgeCore.Fill = new LinearGradientBrush(new GradientStopCollection { _coreTop, _coreBottom }, 90);
        var glow = new RadialGradientBrush(Color.FromArgb(0x66, 0x0A, 0x84, 0xFF), Color.FromArgb(0x00, 0x0A, 0x84, 0xFF));
        glow.Freeze();
        BadgeGlow.Fill = glow;
        VersionText.Text = typeof(MainWindow).Assembly.GetName().Version is { } v ? $"{v.Major}.{v.Minor}.{v.Build}" : "—";
        try { AutoStartSwitch.IsChecked = AutoStart.IsEnabled(); }
        catch { AutoStartSwitch.IsEnabled = false; }
        try { ExplorerMenu.IsChecked = ExplorerIntegration.IsInstalled(); }
        catch (Exception ex) { ExplorerMenu.IsEnabled = false; ExplorerMenu.ToolTip = DisplayText.Plain(ex.Message); }
        if (!DailyLauncher.CanRegister())
        {
            if (AutoStartSwitch.IsChecked != true)
            { AutoStartSwitch.IsEnabled = false; AutoStartSwitch.ToolTip = "请从已安装的日用版本设置登录时启动。"; }
            if (ExplorerMenu.IsChecked != true)
            { ExplorerMenu.IsEnabled = false; ExplorerMenu.ToolTip = "请从已安装的日用版本添加右键菜单。"; }
        }
        Backdrop.Attach(this);
        Theme.Changed += RefreshLook;
        ApplyLook(ReceiverLook.Off);
        UpdatePinVisual();
    }

    private void RefreshLook()
    {
        var look = _look ?? ReceiverLook.Off;
        _look = null;
        ApplyLook(look);
    }

    // ------------------------------------------------------------ show / hide

    internal void ShowPanel(bool? pin, bool settings = false)
    {
        if (_closing) return;
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        if (pin is bool p) { _pinned = p; UpdatePinVisual(); }
        if (settings != _onSettings) Navigate(settings, animate: IsVisible);
        if (!IsVisible || _hiding)
        {
            ++_showVersion;
            _hiding = false;
            bool entering = !IsVisible;
            if (entering)
            {
                if (!_userMoved) PositionInCorner();
                Show();
            }
            Motion.To(Shell, OpacityProperty, 1, 240, from: entering ? 0 : Shell.Opacity);
            Motion.To(ShellShift, TranslateTransform.YProperty, 0, 380, from: entering ? 18 : ShellShift.Y);
        }
        Activate();
    }

    internal void HidePanel()
    {
        if (!IsVisible || _hiding) return;
        if (_sessionId is not null)
        {
            WindowState = WindowState.Minimized;
            return;
        }
        _hiding = true;
        int version = ++_showVersion;
        Motion.To(ShellShift, TranslateTransform.YProperty, 10, 150);
        Motion.To(Shell, OpacityProperty, 0, 150, completed: () =>
        {
            if (version != _showVersion) return;
            Hide();
            _hiding = false;
            if (_onSettings) Navigate(false, animate: false);
            NotifyStillRunning();
        });
    }

    internal void TogglePanelFromTray()
    {
        // A click on the tray icon first deactivates (and hides) the open
        // flyout. Its 150 ms exit animation may still be visible here.
        if ((_hiding || !IsVisible) && (DateTime.UtcNow - _lastAutoHide).TotalMilliseconds < 400) return;
        if (IsVisible && !_hiding && WindowState != WindowState.Minimized) HidePanel();
        else ShowPanel(null);
    }

    private void OnDeactivated(object? sender, EventArgs e)
    {
        if (_sessionId is not null || _pinned || _suppressAutoHide || _hiding || _closing || !IsVisible) return;
        _lastAutoHide = DateTime.UtcNow;
        HidePanel();
    }

    private static (Rect work, string edge) WorkArea()
    {
        var work = SystemParameters.WorkArea;
        double w = SystemParameters.PrimaryScreenWidth;
        string edge = work.Top > 0 ? "top" : work.Left > 0 ? "left" : work.Right < w - 1 ? "right" : "bottom";
        return (work, edge);
    }

    private void PositionInCorner()
    {
        var (work, edge) = WorkArea();
        Left = edge == "left" ? work.Left + Gap : work.Right - Width - Gap;
        Top = edge == "top" ? work.Top + Gap : work.Bottom - Height - Gap;
    }

    private void PlaceBesidePanel(Window window)
    {
        var (work, edge) = WorkArea();
        window.WindowStartupLocation = WindowStartupLocation.Manual;
        double w = window.Width, h = window.Height;
        double left = work.Right - w - Gap, top = work.Bottom - h - Gap;
        if (IsVisible && !_hiding)
        {
            left = Left - w - Gap;
            if (left < work.Left + Gap && Left + Width + w + 2 * Gap <= work.Right)
                left = Left + Width + Gap;
            top = edge == "top" ? Top : Top + Height - h;
        }
        window.Left = Math.Clamp(left, work.Left + Gap, Math.Max(work.Left + Gap, work.Right - w - Gap));
        window.Top = Math.Clamp(top, work.Top + Gap, Math.Max(work.Top + Gap, work.Bottom - h - Gap));
    }

    private void NotifyStillRunning()
    {
        if (_stillRunningShown) return;
        _stillRunningShown = true;
        Notify?.Invoke("MarcoDrop 仍在后台运行", "点按任务栏角落的隔空投送图标即可随时打开。");
    }

    // --------------------------------------------------------------- header

    private void OnHeaderMouseDown(object sender, MouseButtonEventArgs e)
    {
        _headerPress = e.ChangedButton == MouseButton.Left && e.ClickCount == 1 &&
            FindAncestor<Button>(e.OriginalSource as DependencyObject) is null ? e.GetPosition(this) : null;
    }

    private void OnHeaderMouseMove(object sender, MouseEventArgs e)
    {
        if (e.LeftButton != MouseButtonState.Pressed) { _headerPress = null; return; }
        if (_headerPress is not { } origin) return;
        var delta = e.GetPosition(this) - origin;
        if (Math.Abs(delta.X) < SystemParameters.MinimumHorizontalDragDistance &&
            Math.Abs(delta.Y) < SystemParameters.MinimumVerticalDragDistance) return;
        _headerPress = null;
        if (!_pinned) { _pinned = true; UpdatePinVisual(); }
        try { DragMove(); _userMoved = true; } catch (InvalidOperationException) { }
    }

    private static T? FindAncestor<T>(DependencyObject? d) where T : DependencyObject
    {
        while (d is not null and not T)
            d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d);
        return d as T;
    }

    private void OnPin(object sender, RoutedEventArgs e)
    {
        _pinned = !_pinned;
        if (!_pinned && _userMoved)
        {
            _userMoved = false;
            var (work, edge) = WorkArea();
            double left = edge == "left" ? work.Left + Gap : work.Right - Width - Gap;
            double top = edge == "top" ? work.Top + Gap : work.Bottom - Height - Gap;
            // Glide back into the corner.
            BeginAnimation(LeftProperty, new DoubleAnimation(Left, left, TimeSpan.FromMilliseconds(320)) { EasingFunction = Motion.EaseOut, FillBehavior = FillBehavior.Stop });
            BeginAnimation(TopProperty, new DoubleAnimation(Top, top, TimeSpan.FromMilliseconds(320)) { EasingFunction = Motion.EaseOut, FillBehavior = FillBehavior.Stop });
            Left = left;
            Top = top;
        }
        UpdatePinVisual();
    }

    private void UpdatePinVisual()
    {
        PinButton.SetResourceReference(BackgroundProperty, _pinned ? "AccentSoft" : "Fill");
        PinButton.SetResourceReference(ForegroundProperty, _pinned ? "AccentText" : "Secondary");
        PinButton.ToolTip = _pinned ? "取消固定（失去焦点时自动收起）" : "固定面板";
    }

    private void OnOpenSettings(object sender, RoutedEventArgs e) => Navigate(true, animate: true);
    private void OnNavBack(object sender, RoutedEventArgs e) => Navigate(false, animate: true);

    private void Navigate(bool settings, bool animate)
    {
        _onSettings = settings;
        double ms = animate ? 340 : 0;
        double width = ActualWidth > 0 ? ActualWidth : Width;
        var ease = new QuinticEase { EasingMode = EasingMode.EaseOut };
        ease.Freeze();
        // iOS-style push: the incoming page slides in fully, the outgoing
        // page drifts a little and fades (parallax).
        Motion.To(HomeShift, TranslateTransform.XProperty, settings ? -width * 0.28 : 0, ms, ease: ease);
        Motion.To(HomePage, OpacityProperty, settings ? 0 : 1, ms * 0.8, ease: ease);
        Motion.To(SettingsShift, TranslateTransform.XProperty, settings ? 0 : width, ms, ease: ease);
        Motion.To(SettingsPage, OpacityProperty, settings ? 1 : 0, ms * 0.8, ease: ease);
        HomePage.IsHitTestVisible = !settings;
        SettingsPage.IsHitTestVisible = settings;
        KeyboardNavigation.SetTabNavigation(HomePage, settings ? KeyboardNavigationMode.None : KeyboardNavigationMode.Continue);
        KeyboardNavigation.SetTabNavigation(SettingsPage, settings ? KeyboardNavigationMode.Continue : KeyboardNavigationMode.None);
        Motion.SwapText(HeaderTitle, settings ? "设置" : "隔空投送");
        NavBack.Visibility = Visibility.Visible;
        Motion.To(NavBack, OpacityProperty, settings ? 1 : 0, ms * 0.7, completed: () =>
        {
            if (!_onSettings) NavBack.Visibility = Visibility.Collapsed;
        });
        OpenSettings.IsHitTestVisible = !settings;
        OpenSettings.IsTabStop = !settings;
        Motion.To(OpenSettings, OpacityProperty, settings ? 0 : 1, ms * 0.7);
        if (IsKeyboardFocusWithin) (settings ? NavBack : OpenSettings).Focus();

        var oldHost = settings ? HomeNoticeHost : SettingsNoticeHost;
        var newHost = settings ? SettingsNoticeHost : HomeNoticeHost;
        oldHost.Child = null;
        newHost.Child = Notice;
    }

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.O && Keyboard.Modifiers == ModifierKeys.Control)
        {
            ShowSender([]);
            e.Handled = true;
        }
        else if (e.Key == Key.F5 && RefreshNetwork.IsEnabled)
        {
            RefreshInterfaces();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape)
        {
            if (_onSettings) Navigate(false, animate: true);
            else HidePanel();
            e.Handled = true;
        }
    }

    // ------------------------------------------------------------- settings

    private void OnQuit(object sender, RoutedEventArgs e) => Quit();

    private void OnAutoStart(object sender, RoutedEventArgs e)
    {
        try { AutoStart.Set(AutoStartSwitch.IsChecked == true); }
        catch (Exception ex)
        {
            try { AutoStartSwitch.IsChecked = AutoStart.IsEnabled(); } catch { AutoStartSwitch.IsEnabled = false; }
            SetNotice("无法更改登录时启动。" + DisplayText.Plain(ex.Message));
        }
    }

    private void OnExplorerMenu(object sender, RoutedEventArgs e)
    {
        try
        {
            ExplorerIntegration.SetInstalled(ExplorerMenu.IsChecked == true);
            if (ExplorerMenu.IsChecked == true)
                SetNotice("已添加「用 MarcoDrop 发送」。Windows 11 可在文件右键的「显示更多选项」中找到。", success: true);
        }
        catch (Exception ex)
        {
            try { ExplorerMenu.IsChecked = ExplorerIntegration.IsInstalled(); } catch { ExplorerMenu.IsEnabled = false; }
            SetNotice(DisplayText.Plain(ex.Message));
        }
    }

    // ---------------------------------------------------------- tray bridge

    internal bool IsReceiveOn => Equals(ToggleReceiver.Tag, "On");

    internal void ToggleReceiveFromTray()
    {
        if (ToggleReceiver.IsEnabled) OnToggle(ToggleReceiver, new RoutedEventArgs());
    }

    // ---------------------------------------------------------- AirDrop badge

    private void ApplyLook(ReceiverLook look)
    {
        TrayStateChanged?.Invoke(look switch
        {
            ReceiverLook.Live => TrayState.Live,
            ReceiverLook.Waiting or ReceiverLook.Busy => TrayState.Waiting,
            _ => TrayState.Off
        }, "MarcoDrop · " + ListenTitle.Text);
        if (_look == look) return;
        bool first = _look is null;
        _look = look;
        bool dark = Theme.IsDark;
        var (top, bottom) = look switch
        {
            ReceiverLook.Live or ReceiverLook.Waiting => (Color.FromRgb(0x4C, 0xAE, 0xFF), Color.FromRgb(0x0A, 0x6C, 0xFF)),
            ReceiverLook.Busy => (Color.FromRgb(0x8C, 0xC4, 0xFF), Color.FromRgb(0x4A, 0x94, 0xF0)),
            ReceiverLook.Failed => (Color.FromRgb(0xFF, 0xB8, 0x4D), Color.FromRgb(0xFF, 0x8A, 0x00)),
            _ => dark ? (Color.FromRgb(0x5E, 0x5E, 0x63), Color.FromRgb(0x46, 0x46, 0x4A))
                      : (Color.FromRgb(0xD1, 0xD1, 0xD6), Color.FromRgb(0xB4, 0xB4, 0xBA))
        };
        if (first)
        {
            _coreTop.BeginAnimation(GradientStop.ColorProperty, null);
            _coreBottom.BeginAnimation(GradientStop.ColorProperty, null);
            _coreTop.Color = top;
            _coreBottom.Color = bottom;
        }
        else
        {
            _coreTop.BeginAnimation(GradientStop.ColorProperty, new ColorAnimation(top, TimeSpan.FromMilliseconds(420)) { EasingFunction = Motion.EaseOut });
            _coreBottom.BeginAnimation(GradientStop.ColorProperty, new ColorAnimation(bottom, TimeSpan.FromMilliseconds(420)) { EasingFunction = Motion.EaseOut });
        }
        ListenDot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, look switch
        {
            ReceiverLook.Live => "Green",
            ReceiverLook.Waiting or ReceiverLook.Busy => "Orange",
            ReceiverLook.Failed => "Red",
            _ => "Tertiary"
        });

        // Spinner while the service is starting or stopping.
        var rotate = (RotateTransform)BadgeSpinner.RenderTransform;
        if (look == ReceiverLook.Busy)
        {
            rotate.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(1)) { RepeatBehavior = RepeatBehavior.Forever });
            Motion.To(BadgeSpinner, OpacityProperty, 1, 200);
        }
        else
        {
            Motion.To(BadgeSpinner, OpacityProperty, 0, 220, completed: () =>
            {
                if (_look != ReceiverLook.Busy) rotate.BeginAnimation(RotateTransform.AngleProperty, null);
            });
        }

        // Ripple glow + a wave travelling outward through the AirDrop arcs.
        var arcs = new[] { Arc1, Arc2, Arc3 };
        var glowScale = (ScaleTransform)BadgeGlow.RenderTransform;
        if (look is ReceiverLook.Live or ReceiverLook.Waiting)
        {
            double period = look == ReceiverLook.Live ? 1.8 : 2.8;
            for (int i = 0; i < arcs.Length; i++)
            {
                var wave = new DoubleAnimationUsingKeyFrames { RepeatBehavior = RepeatBehavior.Forever, Duration = TimeSpan.FromSeconds(period) };
                double t = period * (0.12 + i * 0.16);
                wave.KeyFrames.Add(new LinearDoubleKeyFrame(0.45, KeyTime.FromTimeSpan(TimeSpan.Zero)));
                wave.KeyFrames.Add(new SplineDoubleKeyFrame(1, KeyTime.FromTimeSpan(TimeSpan.FromSeconds(t)), new KeySpline(0.3, 0, 0.2, 1)));
                wave.KeyFrames.Add(new SplineDoubleKeyFrame(0.45, KeyTime.FromTimeSpan(TimeSpan.FromSeconds(Math.Min(period, t + period * 0.45))), new KeySpline(0.4, 0, 0.6, 1)));
                arcs[i].BeginAnimation(OpacityProperty, wave);
            }
            var grow = new DoubleAnimation(0.85, 1.3, TimeSpan.FromSeconds(period)) { RepeatBehavior = RepeatBehavior.Forever, EasingFunction = Motion.EaseOut };
            glowScale.BeginAnimation(ScaleTransform.ScaleXProperty, grow);
            glowScale.BeginAnimation(ScaleTransform.ScaleYProperty, grow);
            BadgeGlow.BeginAnimation(OpacityProperty, new DoubleAnimation(0.9, 0, TimeSpan.FromSeconds(period)) { RepeatBehavior = RepeatBehavior.Forever });
        }
        else
        {
            foreach (var arc in arcs) Motion.To(arc, OpacityProperty, look == ReceiverLook.Busy ? 0.7 : 1, 300);
            Motion.To(BadgeGlow, OpacityProperty, 0, 300, completed: () =>
            {
                if (_look is ReceiverLook.Live or ReceiverLook.Waiting) return;
                glowScale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
                glowScale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
            });
        }
    }

    private void ShowDropOverlay(bool show)
    {
        if (_dropVisible == show) return;
        _dropVisible = show;
        int version = ++_dropVersion;
        if (show)
        {
            DropOverlay.Visibility = Visibility.Visible;
            Motion.To(DropOverlay, OpacityProperty, 1, 160);
            Motion.To(Motion.Shift(DropPrompt), TranslateTransform.YProperty, 0, 300, from: 10);
        }
        else
        {
            Motion.To(DropOverlay, OpacityProperty, 0, 160, completed: () =>
            {
                if (version == _dropVersion) DropOverlay.Visibility = Visibility.Collapsed;
            });
        }
    }
}
