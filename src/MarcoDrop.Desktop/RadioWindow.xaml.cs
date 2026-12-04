using System.Windows;
using MarcoDrop.Bluetooth;
using MarcoDrop.Discovery;

namespace MarcoDrop.Desktop;

public partial class RadioWindow : Window
{
    private readonly AirDropWakeListener listener = new();
    private CancellationTokenSource? watch;
    private bool closed;

    public RadioWindow()
    {
        InitializeComponent();
        Backdrop.Attach(this);
    }

    private void OnCloseWindow(object sender, RoutedEventArgs e) => Close();

    private void OnHeaderMouseDown(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (e.ChangedButton != System.Windows.Input.MouseButton.Left || e.ClickCount != 1) return;
        try { DragMove(); } catch (InvalidOperationException) { }
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        Motion.Enter(Body, rise: 10);
        try
        {
            var links = AwdlInterfaces.FindAvailable();
            LinkStatus.Text = links.Count == 0 ? "等待 AWDL 无线链路" : $"已接入 {links[0].Name}";
            LinkDescription.Text = links.Count == 0
                ? "MarcoDrop 还没有可用于隔空投送的网络接口。"
                : "回到首页打开接收，再去 iPhone 的隔空投送列表查看。";
        }
        catch (Exception ex)
        {
            LinkStatus.Text = "无线链路状态未知";
            LinkDescription.Text = DisplayText.Plain(ex.Message);
        }

        try
        {
            var report = await Task.Run(WindowsRadioInventory.Read);
            if (closed) return;
            AdapterDetails.Text = report.Adapters.Count == 0 ? "未能读取无线网卡。" :
                string.Join("\n\n", report.Adapters.Select(FormatAdapter));
            DriverDetails.Text = string.Join("\n", report.Notes);
            DriverDetails.Visibility = DriverDetails.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        }
        catch (Exception ex)
        {
            if (!closed) AdapterDetails.Text = $"读取网卡信息失败。{DisplayText.Plain(ex.Message)}";
        }
    }

    private static string FormatAdapter(WindowsRadioAdapter adapter)
    {
        string aware = adapter.WiFiAwareSupported switch { true => "支持", false => "不支持", null => "未报告" };
        var driver = $"{adapter.DriverProvider} {adapter.DriverVersion}".Trim();
        var lines = new List<string> { adapter.Description };
        if (driver.Length != 0) lines.Add($"驱动  {driver}");
        if (adapter.HardwareId is { Length: > 0 } hardwareId) lines.Add(hardwareId);
        lines.Add($"网络监视模式  {adapter.MonitorCapability}     Wi-Fi Aware  {aware}");
        return string.Join("\n", lines);
    }

    private async void OnWatch(object sender, RoutedEventArgs e)
    {
        if (watch is not null)
        {
            watch.Cancel();
            return;
        }
        using var source = new CancellationTokenSource();
        watch = source;
        WatchButton.Content = "停止检测";
        WatchProgress.Visibility = Visibility.Visible;
        WatchProgress.IsIndeterminate = true;
        Motion.SwapText(WatchState, "正在监听附近的投送请求…");
        Motion.SwapText(WatchDetails, "找到第一个符合条件的广播后即结束，最长等待 30 秒。");
        try
        {
            var result = await listener.ListenAsync(TimeSpan.FromSeconds(30), source.Token);
            if (closed) return;
            WatchState.Text = result.Status switch
            {
                WakeStatus.Detected => "已检测到附近的隔空投送请求",
                WakeStatus.TimedOut => "30 秒内没有检测到投送请求",
                WakeStatus.Cancelled => "已停止检测",
                WakeStatus.NoAdapter => "未检测到蓝牙适配器",
                WakeStatus.RadioOff => "蓝牙已关闭",
                WakeStatus.PermissionDenied => "Windows 拒绝了蓝牙访问",
                WakeStatus.Unsupported => "本机无法监听低功耗蓝牙广播",
                WakeStatus.Busy => "检测已在运行",
                _ => "检测未能完成"
            };
            WatchDetails.Text = result.Status == WakeStatus.Detected
                ? "已收到蓝牙信号。请在 iPhone 的隔空投送列表查看电脑是否出现。"
                : DisplayText.Plain(result.Detail);
        }
        catch (Exception ex)
        {
            if (closed) return;
            WatchState.Text = "检测未能完成";
            WatchDetails.Text = DisplayText.Plain(ex.Message);
        }
        finally
        {
            watch = null;
            if (!closed)
            {
                WatchButton.Content = "检测 30 秒";
                WatchProgress.IsIndeterminate = false;
                WatchProgress.Visibility = Visibility.Collapsed;
            }
        }
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        closed = true;
        watch?.Cancel();
    }
}
