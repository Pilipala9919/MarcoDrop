using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

namespace MarcoDrop.Desktop;

public partial class App : Application
{
    private DesktopActivation? activation;
    private TrayIcon? tray;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        try
        {
            Theme.Initialize();
            var options = DesktopStartupOptions.Parse(e.Args);
            DesktopStartupOptions.SetCurrent(options);
            bool daily = !options.Portable && options.SessionId is not null;
            if (options.ForwardDaily)
            {
                Shutdown(await DesktopActivation.TryForwardDailyAsync(options.SendPaths) ? 0 : 2);
                return;
            }
            if (!options.Portable && !daily && !options.Background &&
                await DesktopActivation.TryForwardDailyAsync(options.SendPaths))
            {
                Shutdown();
                return;
            }
            activation = new DesktopActivation(options.Portable, daily);
            if (!activation.IsOwner)
            {
                if (!string.IsNullOrEmpty(options.SessionId))
                {
                    Shutdown(2);
                    return;
                }
                if (!await activation.ForwardAsync(options.SendPaths))
                    MessageBox.Show("MarcoDrop 正在关闭或发送另一项文件。请稍后重试。", "MarcoDrop");
                Shutdown();
                return;
            }
            var window = new MainWindow(options.WaitAx101, options.SessionId, options.SessionReceiptsPath);
            MainWindow = window;
            window.Closed += (_, _) => Shutdown();
            SessionEnding += window.OnSessionEnding;

            tray = new TrayIcon();
            tray.Activated += window.TogglePanelFromTray;
            tray.BalloonClicked += () => window.ShowPanel(null);
            tray.MenuRequested += point => ShowTrayMenu(window, point);
            window.TrayStateChanged += (state, tip) => tray.SetState(state, tip);
            window.Notify += (title, text) => tray.ShowBalloon(title, text);

            window.StartServices();
            activation.Start(files => Dispatcher.InvokeAsync(() => window.ActivateFromShell(files)).Task);
            if (!options.Background || options.SessionId is not null) window.ShowPanel(pin: true);
            if (options.SendPaths.Length != 0) window.ActivateFromShell(options.SendPaths);
        }
        catch (Exception ex)
        {
            if (!e.Args.Contains("--forward-daily", StringComparer.Ordinal)) MessageBox.Show(DisplayText.Plain(ex.Message), "MarcoDrop");
            Shutdown(1);
        }
    }

    private void ShowTrayMenu(MainWindow window, Point at)
    {
        MenuItem Item(string header, Action run, bool? check = null)
        {
            var item = new MenuItem { Header = header };
            if (check is bool c) { item.IsCheckable = true; item.IsChecked = c; }
            item.Click += (_, _) => run();
            return item;
        }
        var receive = Item("接收文件", window.ToggleReceiveFromTray, check: window.IsReceiveOn);
        receive.IsEnabled = window.ToggleReceiver.IsEnabled;
        var menu = new ContextMenu
        {
            Placement = PlacementMode.AbsolutePoint,
            HorizontalOffset = at.X,
            VerticalOffset = at.Y,
            Items =
            {
                Item("打开 MarcoDrop", () => window.ShowPanel(null)),
                new Separator(),
                receive,
                Item("发送文件…", () => window.ActivateFromShell([], openSender: true)),
                Item("打开收件文件夹", window.OpenInbox),
                new Separator(),
                Item("设置…", () => window.ShowPanel(null, settings: true)),
                Item("退出 MarcoDrop", window.Quit)
            }
        };
        tray?.Foreground();
        menu.IsOpen = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        tray?.Dispose();
        activation?.Dispose();
        base.OnExit(e);
    }
}
