using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using MarcoDrop.Bluetooth;
using MarcoDrop.Discovery;
using MarcoDrop.Protocol;
using Microsoft.Win32;

namespace MarcoDrop.Desktop;

public partial class MainWindow : Window
{
    private readonly WorkspaceState _workspace;
    private readonly SemaphoreSlim _offerSlot = new(1);
    private readonly string _instanceId = Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
    private readonly DispatcherTimer _networkTimer = new() { Interval = TimeSpan.FromMilliseconds(500) };
    private readonly Ax101DiscoveryControl _wirelessDiscovery = new();
    private readonly AirDropWakePublisher _wakePublisher = new();
    private CancellationTokenSource? _startupWakeCancel;
    private Task _startupWakeTask = Task.CompletedTask;
    private ReceiverServer? _server;
    private IAsyncDisposable? _advertisement;
    private CancellationTokenSource? _lifetime;
    private AwdlInterface? _activeInterface;
    private ulong _activeAx101Binding;
    private IReadOnlyList<AwdlInterface> _available = [];
    private Task _transition = Task.CompletedTask;
    private Task _sendNote = Task.CompletedTask;
    private string? _noteStatus;
    private string? _networkError;
    private string? _operation;
    private bool _closing;
    private readonly Ax101ReceiveSession _ax101Receive = new();
    private bool WaitingForAx101 => _ax101Receive.Requested && _server is null;
    private bool _canClose;
    private SendWindow? _sendWindow;
    private bool _sendRequestsRadio;
    private volatile bool _transferBusy;
    private readonly bool _autoWaitAx101;
    private readonly string? _sessionId;
    private readonly string? _sessionReceiptsPath;
    private readonly DailyLauncher? _dailyLauncher;
    private readonly bool _revealHistory;
    private readonly object _sessionReceiptLock = new();
    private DateTimeOffset? _serviceAdvertisedUtc;
    private DateTimeOffset? _peerProvenUtc;
    private readonly DispatcherTimer _noticeTimer = new() { Interval = TimeSpan.FromSeconds(9) };
    private int _noticeVersion;
    private bool _noticeHiding;

    public MainWindow() : this(false) { }

    public MainWindow(bool autoWaitAx101, string? sessionId = null, string? sessionReceiptsPath = null)
    {
        _autoWaitAx101 = autoWaitAx101;
        _sessionId = sessionId;
        _sessionReceiptsPath = sessionReceiptsPath;
        _dailyLauncher = DailyLauncher.ForInstalledTray();
        _revealHistory = ReceiptFileAction.RevealOnly(sessionId != null);
        Application.Current.Resources["OpenHistoryAction"] = _revealHistory ? "在资源管理器中选中" : "打开";
        if (!string.IsNullOrEmpty(sessionId) && !string.IsNullOrEmpty(sessionReceiptsPath))
        {
            _wirelessDiscovery.DiagnosticLog = msg =>
                AppendSessionProtocolEvent(sessionId, sessionReceiptsPath, "ReceiverLog", new { Detail = msg });
        }
        InitializeComponent();
        // The managed radio host closes this process through Process.CloseMainWindow.
        // Give its panel a stable unowned HWND even when another sheet has focus.
        if (_sessionId is not null) ShowInTaskbar = true;
        InitializePanel();
        if (_dailyLauncher != null)
        {
            WaitForAx101.Content = "开启无线会话";
            WaitForAx101.ToolTip = "Windows 会请求管理员确认。会话期间 AX101 用于隔空投送，关闭无线会话后恢复 Wi-Fi。";
        }
        _noticeTimer.Tick += (_, _) => SetNotice(null);
        _workspace = WorkspaceState.Load(out var warning);
        ComputerName.Text = Environment.MachineName;
        _networkTimer.Tick += (_, _) => RefreshInterfaces();
        UpdateFolder();
        UpdateHistory();
        SetNotice(warning);
    }

    private bool _servicesStarted;

    /// <summary>
    /// Start discovery and the receiver state machine. Independent of the
    /// panel being visible, so the app can idle silently in the tray.
    /// </summary>
    internal void StartServices()
    {
        if (_servicesStarted) return;
        _servicesStarted = true;
        _wirelessDiscovery.LinkChanged += OnAddressChanged;
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += OnAddressChanged;
        if (_autoWaitAx101) SetReceiverRadio(true);
        RefreshInterfaces();
        _networkTimer.Start();
    }

    private void OnRefreshNetwork(object sender, RoutedEventArgs e) => RefreshInterfaces();

    private void OnAddressChanged(object? sender, EventArgs e) =>
        Dispatcher.InvokeAsync(RefreshInterfaces, DispatcherPriority.Normal);

    private async void OnWaitForAx101(object sender, RoutedEventArgs e)
    {
        if (_server is not null || _operation is not null || _closing) return;
        if (_dailyLauncher != null) { SetNotice(await _dailyLauncher.OpenAsync([])); return; }
        SetReceiverRadio(true);
        SetNotice(null);
        RefreshInterfaces();
    }

    private void OnRadioDetails(object sender, RoutedEventArgs e)
    {
        var radio = new RadioWindow();
        if (_sessionId is not null && IsLoaded) radio.Owner = this;
        radio.Show();
        radio.Activate();
    }

    private void RefreshInterfaces()
    {
        _wirelessDiscovery.Tick();
        _sendWindow?.CheckBinding();
        if (_operation is not null || _closing) return;
        IReadOnlyList<AwdlInterface> allAdapters = [];
        try
        {
            allAdapters = AwdlInterfaces.FindAvailable();
            _available = allAdapters.Where(adapter =>
                !AwdlInterfaces.IsAx101(adapter.Id, adapter.Name) || _wirelessDiscovery.BindingFor(adapter) != 0).ToArray();
            _networkError = null;
        }
        catch (Exception ex)
        {
            _available = [];
            _networkError = DisplayText.Plain(ex.Message);
        }
        var selected = NetworkSelector.SelectedItem as AwdlInterface;
        NetworkSelector.ItemsSource = _available;
        var native = _available.FirstOrDefault(a => AwdlInterfaces.IsAx101(a.Id, a.Name));
        var binding = native is null ? 0 : _wirelessDiscovery.BindingFor(native);
        bool canStart = _networkError is null && _ax101Receive.ObserveBinding(binding);
        NetworkSelector.SelectedItem = _available.FirstOrDefault(a => a == selected) ?? native ?? _available.FirstOrDefault();
        NetworkSelector.Visibility = _available.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
        if (_activeInterface is not null && AwdlInterfaces.IsAx101(_activeInterface.Id, _activeInterface.Name))
        {
            var osNative = allAdapters.FirstOrDefault(a => a.Id == _activeInterface.Id &&
                a.Index == _activeInterface.Index && a.Address.Equals(_activeInterface.Address));
            if (!_ax101Receive.Requested || osNative is null)
            {
                _transition = ChangeListenerAsync(start: false, _ax101Receive.Requested ? "AX101 链路已断开，正在等待重新连接。" :
                    "接收接口已断开，服务已停止。重新连接后可以再次开始接收。");
                return;
            }
            ulong liveBinding = _wirelessDiscovery.BindingFor(osNative);
            if (liveBinding != _activeAx101Binding)
            {
                _activeAx101Binding = liveBinding;
                _peerProvenUtc = null;
                IPAddress? peerAddress = liveBinding != 0 ? _wirelessDiscovery.PeerAddressFor(osNative, liveBinding) : null;
                if (liveBinding != 0)
                {
                    _ax101Receive.ObserveBinding(liveBinding);
                    _serviceAdvertisedUtc = DateTimeOffset.UtcNow;
                    (_advertisement as AirDropAdvertisement)?.AnnounceNow(peerAddress);
                    if (!string.IsNullOrEmpty(_sessionId) && !string.IsNullOrEmpty(_sessionReceiptsPath))
                    {
                        AppendSessionProtocolEvent(_sessionId, _sessionReceiptsPath, "ServiceAdvertised", new
                        {
                            Adapter = osNative.Name,
                            Address = osNative.Address.ToString(),
                            Peer = peerAddress?.ToString(),
                            Port = _server?.Port ?? AwdlInterfaces.Ax101ReceiverPort,
                            Binding = liveBinding
                        });
                    }
                }
                else
                {
                    (_advertisement as AirDropAdvertisement)?.SetPeer(null);
                }
            }
        }
        else if (_activeInterface is not null && !_available.Any(a => a.Id == _activeInterface.Id &&
            a.Index == _activeInterface.Index && a.Address.Equals(_activeInterface.Address)))
        {
            _transition = ChangeListenerAsync(start: false, "接收接口已断开，服务已停止。重新连接后可以再次开始接收。");
            return;
        }
        if (_server is null && native is not null && canStart)
        {
            NetworkSelector.SelectedItem = native;
            _transition = ChangeListenerAsync(start: true);
            return;
        }
        UpdateService();
    }

    private void OnNetworkSelection(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded && _operation is null) UpdateService();
    }

    private async void OnToggle(object sender, RoutedEventArgs e)
    {
        if (_closing || _operation is not null) return;
        if (WaitingForAx101)
        {
            SetReceiverRadio(false);
            SetNotice(null);
            UpdateService();
            return;
        }
        var selected = NetworkSelector.SelectedItem as AwdlInterface;
        SetReceiverRadio(_server is null && selected is not null && AwdlInterfaces.IsAx101(selected.Id, selected.Name));
        _transition = ChangeListenerAsync(start: _server is null);
        await _transition;
    }

    private async Task ChangeListenerAsync(bool start, string? stoppedMessage = null)
    {
        _operation = start ? "正在启动" : "正在停止";
        SetNotice(null);
        UpdateService();
        try
        {
            if (start) await StartListenerAsync();
            else await StopListenerAsync();
            SetNotice(stoppedMessage);
        }
        catch (Exception ex)
        {
            var reason = DisplayText.Plain(ex.Message);
            try { await StopListenerAsync(); }
            catch (Exception cleanup) { reason += " " + DisplayText.Plain(cleanup.Message); }
            SetNotice($"接收服务操作失败。{reason}");
        }
        finally
        {
            _operation = null;
            UpdateService();
            // Binding notifications may have arrived while registration or
            // cleanup held the transition. Re-read once instead of losing them.
            if (WaitingForAx101 && !_closing) _ = Dispatcher.InvokeAsync(RefreshInterfaces, DispatcherPriority.Background);
        }
    }

    private async Task StartListenerAsync()
    {
        var adapter = NetworkSelector.SelectedItem as AwdlInterface;
        if (adapter is not null && AwdlInterfaces.IsAx101(adapter.Id, adapter.Name))
        {
            _activeAx101Binding = _wirelessDiscovery.BindingFor(adapter);
            await _ax101Receive.StartAsync(_activeAx101Binding, () => _wirelessDiscovery.BindingFor(adapter),
                () => OpenListenerAsync(adapter, independent: true));
            ulong latest = _wirelessDiscovery.BindingFor(adapter);
            if (latest != 0 && latest != _activeAx101Binding)
            {
                _activeAx101Binding = latest;
                (_advertisement as AirDropAdvertisement)?.AnnounceNow(_wirelessDiscovery.PeerAddressFor(adapter, latest));
            }
            return;
        }
        await OpenListenerAsync(adapter, independent: false);
    }

    private async Task OpenListenerAsync(AwdlInterface? adapter, bool independent)
    {
        _noteStatus = null;
        var directory = _workspace.SaveDirectory;
        try { DailyUserFiles.Context.Run(() => Directory.CreateDirectory(directory)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IOException($"无法使用收件目录“{directory}”。请检查写入权限或更改目录。", ex);
        }
        _lifetime = new CancellationTokenSource();
        var token = _lifetime.Token;
        Action<string>? receiverLog = !string.IsNullOrEmpty(_sessionId) && !string.IsNullOrEmpty(_sessionReceiptsPath)
            ? msg => AppendSessionProtocolEvent(_sessionId, _sessionReceiptsPath, "ReceiverLog", new { Detail = msg })
            : null;
        _server = new ReceiverServer(new ReceiverOptions(independent ? "MarcoDrop" : Environment.MachineName, directory)
        {
            FileAccessContext = DailyUserFiles.Context,
            BindAddress = adapter?.Address ?? IPAddress.Loopback,
            Port = independent ? AwdlInterfaces.Ax101ReceiverPort : 0,
            SecondaryPort = independent ? AwdlInterfaces.Ax101DirectDiscoverPort : null,
            OnTransportBusyChanged = independent ? busy =>
            {
                _transferBusy = busy;
                (_advertisement as AirDropAdvertisement)?.SetTransferBusy(busy);
            } : null,
            OnPeerDiscovered = independent ? () => (_advertisement as AirDropAdvertisement)?.NotePeerDiscovered() : null,
            CaptureRemoteDiscover = independent && adapter is not null
                ? address => _wirelessDiscovery.CaptureRemoteDiscover(adapter, address)
                : null,
            OnTransferCommitted = independent && !string.IsNullOrEmpty(_sessionId) && !string.IsNullOrEmpty(_sessionReceiptsPath)
                ? evt => AppendSessionReceipt(_sessionId, _sessionReceiptsPath, evt)
                : null
        }, (offer, requestToken) => ConfirmAsync(offer, directory, token, requestToken),
            log: receiverLog,
            received: files =>
            {
                var paths = files.ToArray();
                Dispatcher.InvokeAsync(() => RecordFiles(paths, directory));
            });
        await _server.StartAsync(token);
        token.ThrowIfCancellationRequested();
        if (adapter is not null)
        {
            _activeInterface = adapter;
            int advertisedPort = independent ? AwdlInterfaces.Ax101DirectDiscoverPort : _server.Port;
            _advertisement = await AirDropAdvertisement.StartAsync(adapter, _instanceId, advertisedPort, token, receiverLog);
            if (_advertisement is AirDropAdvertisement airDropAd && independent)
            {
                ulong initialBinding = _wirelessDiscovery.BindingFor(adapter);
                if (initialBinding != 0)
                    airDropAd.SetPeer(_wirelessDiscovery.PeerAddressFor(adapter, initialBinding));
            }
            _serviceAdvertisedUtc = DateTimeOffset.UtcNow;
            _peerProvenUtc = null;
            if (independent && !string.IsNullOrEmpty(_sessionId) && !string.IsNullOrEmpty(_sessionReceiptsPath))
            {
                AppendSessionProtocolEvent(_sessionId, _sessionReceiptsPath, "ServiceAdvertised", new
                {
                    Adapter = adapter.Name,
                    Address = adapter.Address.ToString(),
                    _server.Port
                });
            }
        }
    }

    private async Task StopListenerAsync()
    {
        var server = _server;
        var advertisement = _advertisement;
        var lifetime = _lifetime;
        _server = null;
        _advertisement = null;
        _lifetime = null;
        _activeInterface = null;
        _activeAx101Binding = 0;
        _transferBusy = false;
        _serviceAdvertisedUtc = null;
        _peerProvenUtc = null;
        try
        {
            lifetime?.Cancel();
            if (advertisement is not null) await advertisement.DisposeAsync();
        }
        finally
        {
            try
            {
                if (server is not null) await server.DisposeAsync();
                await _sendNote;
            }
            finally { lifetime?.Dispose(); }
        }
    }

    private async void OnSendTestNote(object sender, RoutedEventArgs e)
    {
        if (_server is null || _lifetime is null || _activeInterface is not null ||
            _operation is not null || _closing || !_sendNote.IsCompleted) return;
        _noteStatus = "请在接收请求中选择接收或拒绝。";
        _sendNote = SendNoteAsync(_server, _lifetime.Token);
        UpdateService();
        await _sendNote;
        if (!_closing) UpdateService();
    }

    private async Task SendNoteAsync(ReceiverServer server, CancellationToken token)
    {
        try
        {
            var status = await LoopbackNote.SendAsync(server, token);
            _noteStatus = status switch
            {
                HttpStatusCode.OK => "便笺已保存，可在「最近收件」中打开文件位置。",
                HttpStatusCode.Forbidden => "已拒绝这张便笺。可以再次发送。",
                HttpStatusCode.RequestTimeout => "确认已超时。可以再次发送。",
                HttpStatusCode.TooManyRequests => "另一项收件正在进行。请稍后再试。",
                _ => $"便笺发送失败（HTTP {(int)status}）。"
            };
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (OperationCanceledException) { _noteStatus = "便笺请求已超时。可以再次发送。"; }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.InternalServerError)
        {
            _noteStatus = $"接收服务未能保存便笺。请检查收件目录“{_workspace.SaveDirectory}”的写入权限与可用空间。";
        }
        catch (Exception ex)
        {
            if (!token.IsCancellationRequested)
                _noteStatus = "便笺发送失败。" + DisplayText.Plain(ex.Message);
        }
    }

    private async Task<bool> ConfirmAsync(TransferOffer offer, string folder, CancellationToken lifetime, CancellationToken request)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(lifetime, request);
        var token = linked.Token;
        try
        {
            await _offerSlot.WaitAsync(token).ConfigureAwait(false);
            try
            {
                return await Dispatcher.InvokeAsync(() => PromptAsync(offer, folder, token)).Task.Unwrap().ConfigureAwait(false);
            }
            finally { _offerSlot.Release(); }
        }
        catch (OperationCanceledException) { return false; }
    }

    private async Task<bool> PromptAsync(TransferOffer offer, string folder, CancellationToken token)
    {
        if (_closing || token.IsCancellationRequested) return false;
        // The request appears as a toast in the notification corner; the
        // panel itself is not forced open.
        var prompt = new OfferWindow(offer, folder) { Topmost = true };
        if (_sessionId is not null && IsLoaded) prompt.Owner = this;
        var answer = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        prompt.Closed += (_, _) => answer.TrySetResult(prompt.Accepted);
        using var registration = token.Register(() => Dispatcher.InvokeAsync(() =>
        {
            if (prompt.IsVisible) prompt.Close();
        }));
        try { System.Media.SystemSounds.Exclamation.Play(); } catch { }
        prompt.Show();
        prompt.Activate();
        prompt.Focus();
        return await answer.Task && !token.IsCancellationRequested;
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_canClose) return;
        e.Cancel = true;
        // Closing the panel only tucks it away; MarcoDrop keeps waiting in
        // the notification area. Automation sessions still exit on close.
        if (!_closing && string.IsNullOrEmpty(_sessionId))
        {
            HidePanel();
            return;
        }
        Quit();
    }

    private Task? _quitTask;
    private bool _sessionEnding;

    internal void Quit() => _quitTask ??= QuitCoreAsync();

    internal void OnSessionEnding(object? sender, SessionEndingCancelEventArgs args)
    {
        // WPF begins shutdown as soon as SessionEnding returns. Keep the
        // dispatcher servicing cancellations until the normal cleanup ends.
        _sessionEnding = true;
        Quit();
        if (!_quitTask!.IsCompleted)
        {
            var frame = new DispatcherFrame();
            _quitTask.GetAwaiter().OnCompleted(() => frame.Continue = false);
            Dispatcher.PushFrame(frame);
        }
    }

    private async Task QuitCoreAsync()
    {
        if (_closing) return;
        _closing = true;
        _wirelessDiscovery.LinkChanged -= OnAddressChanged;
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged -= OnAddressChanged;
        _networkTimer.Stop();
        _noticeTimer.Stop();
        Theme.Changed -= RefreshLook;
        // Let WPF finish this cancellable Closing event before calling Close again.
        await Dispatcher.Yield(DispatcherPriority.Background);
        try
        {
            CancelStartupWake();
            if (_sendWindow != null) await _sendWindow.StopAndCloseAsync();
            _lifetime?.Cancel();
            await _transition;
            await StopListenerAsync();
            _wirelessDiscovery.Dispose();
            await _startupWakeTask;
            await _wirelessDiscovery.Shutdown;
        }
        catch (Exception ex) { Trace.TraceWarning("接收服务关闭时遇到错误。{0}", ex); }
        finally
        {
            _canClose = true;
            if (!_sessionEnding && !Dispatcher.HasShutdownStarted)
            {
                // A panel that was never shown (tray-only start) has no
                // window to close, so end the application directly.
                if (IsLoaded) Close();
                else Application.Current.Shutdown();
            }
        }
    }

    private void SetReceiverRadio(bool requested)
    {
        bool wasRequested = _ax101Receive.Requested;
        _ax101Receive.SetRequested(requested);
        _wirelessDiscovery.SetRequested(requested || _sendRequestsRadio);
        if (requested && !wasRequested && !_sendRequestsRadio && !_closing)
            StartOneShotStartupWake();
        else if (!requested || _sendRequestsRadio || _closing)
            CancelStartupWake();
    }

    private void SetSenderRadio(bool requested)
    {
        _sendRequestsRadio = requested;
        _wirelessDiscovery.SetRequested(requested || _ax101Receive.Requested);
        if (requested) CancelStartupWake();
    }

    private void StartOneShotStartupWake()
    {
        CancelStartupWake();
        var cts = new CancellationTokenSource();
        _startupWakeCancel = cts;
        Task previous = _startupWakeTask;
        _startupWakeTask = Task.Run(async () =>
        {
            try { await previous.ConfigureAwait(false); } catch { }
            if (!cts.IsCancellationRequested)
                await RunOneShotStartupWakeAsync(cts.Token).ConfigureAwait(false);
        });
    }

    private void CancelStartupWake()
    {
        if (_startupWakeCancel is not { } old) return;
        _startupWakeCancel = null;
        old.Cancel();
        _ = _startupWakeTask.ContinueWith(_ => old.Dispose(), CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    private async Task RunOneShotStartupWakeAsync(CancellationToken token)
    {
        try
        {
            // Initial 2 x 1s Everyone BLE wake burst, followed by a low-duty-cycle 600ms pulse
            // every 4.5s while listening so an iPhone unlocked or opening Share Sheet later
            // wakes its 5 GHz AWDL + Bonjour stack immediately without starving Wi-Fi RX.
            for (int i = 0; i < 2 && !token.IsCancellationRequested; i++)
            {
                var pub = await _wakePublisher.PublishAsync(TimeSpan.FromSeconds(1), null, token).ConfigureAwait(false);
                if (pub.State == WakePublishState.Unavailable) return;
            }
            while (!token.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(4500), token).ConfigureAwait(false);
                if (_server is null || _closing || _transferBusy) continue;
                var pub = await _wakePublisher.PublishAsync(TimeSpan.FromMilliseconds(600), null, token).ConfigureAwait(false);
                if (pub.State == WakePublishState.Unavailable) return;
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex) { Trace.TraceWarning("启动蓝牙短脉冲异常。{0}", ex); }
    }

    private void OnOpenSend(object sender, RoutedEventArgs e) => ShowSender([]);

    internal bool ActivateFromShell(string[] paths, bool openSender = false)
    {
        if (_closing) return false;
        if (paths.Length == 0 && !openSender)
        {
            ShowPanel(null);
            return true;
        }
        return ShowSender(paths);
    }

    private bool ShowSender(string[] paths)
    {
        if (_closing) return false;
        if (_sendWindow is null)
        {
            // Normal tray use leaves the sheet open as the panel tucks away.
            _sendWindow = new SendWindow(_wirelessDiscovery, SetSenderRadio, _instanceId, RecordSentReceipt, RecordSenderDiscovery,
                _dailyLauncher == null ? null : _dailyLauncher.OpenAsync);
            if (_sessionId is not null && IsLoaded) _sendWindow.Owner = this;
            PlaceBesidePanel(_sendWindow);
            _sendWindow.Closed += (_, _) => _sendWindow = null;
            _sendWindow.Show();
        }
        _sendWindow.Activate();
        if (paths.Length == 0) return true;
        if (!_sendWindow.SelectFiles(paths)) return false;
        if (_autoWaitAx101 && _sessionId is not null) _sendWindow.BeginSearch();
        return true;
    }

    private void RecordSenderDiscovery(string detail)
    {
        if (_sessionId is null || _sessionReceiptsPath is null) return;
        try { AppendSessionProtocolEvent(_sessionId, _sessionReceiptsPath, "SenderDiscovery", new { Detail = detail }); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { Trace.TraceWarning("发件发现日志写入失败。{0}", ex.Message); }
    }

    private void UpdateService()
    {
        var selected = NetworkSelector.SelectedItem as AwdlInterface;
        bool running = _server is not null && _operation is null;
        bool advertised = running && _advertisement is not null;
        bool awaitingProof = advertised && _activeAx101Binding != 0 && !_wirelessDiscovery.HasPeerProof(_activeAx101Binding);
        if (advertised && _activeAx101Binding != 0 && !awaitingProof && _peerProvenUtc is null)
        {
            _peerProvenUtc = DateTimeOffset.UtcNow;
            if (!string.IsNullOrEmpty(_sessionId) && !string.IsNullOrEmpty(_sessionReceiptsPath))
            {
                AppendSessionProtocolEvent(_sessionId, _sessionReceiptsPath, "PeerProven", new { Binding = _activeAx101Binding });
            }
        }
        bool startFailed = WaitingForAx101 && selected is not null &&
            _ax101Receive.FailedFor(_wirelessDiscovery.BindingFor(selected));
        bool busy = _operation is not null || _closing;
        ToggleReceiver.IsEnabled = !busy;
        WaitForAx101.Visibility = !busy && !running && !WaitingForAx101 &&
            (selected is null || !AwdlInterfaces.IsAx101(selected.Id, selected.Name)) ? Visibility.Visible : Visibility.Collapsed;
        SendTestNote.Visibility = running && !advertised ? Visibility.Visible : Visibility.Collapsed;
        SendTestNote.IsEnabled = !busy && _sendNote.IsCompleted;
        ChangeFolder.IsEnabled = !busy && !running;
        ChangeFolder.ToolTip = running ? "停止接收后可以更改目录" : null;
        RefreshNetwork.IsEnabled = !busy;
        NetworkSelector.IsEnabled = !busy && !running;
        ListenEyebrow.Text = running && !advertised ? "本机回环测试" : "本机接收服务";
        bool waitingPeerOnWarmInterface = advertised && _activeInterface is not null &&
            AwdlInterfaces.IsAx101(_activeInterface.Id, _activeInterface.Name) && _activeAx101Binding == 0;
        Motion.SwapText(ListenTitle, _operation ?? (waitingPeerOnWarmInterface ? "正在等待附近 iPhone" : awaitingProof ? "正在等待 iPhone 建立连接" : advertised ? "正在等待收件" : running ? "本机测试运行中" :
            startFailed ? "接收服务启动失败" : WaitingForAx101 ? "正在等待 AX101 链路" : "接收已关闭"));
        Motion.SwapText(ListenHint, startFailed ? "可停止等待后重试。连接新对端时会自动重试。" :
            WaitingForAx101 ? _wirelessDiscovery.LinkError ?? (_wirelessDiscovery.HasAcknowledgedRequest
            ? "驱动已接受发现请求，正在等待专用 IPv6 链路。"
            : "正在等待 MarcoDrop 的 AX101 驱动接受发现请求。专用链路就绪后会自动接收。") :
            waitingPeerOnWarmInterface ? "专用接口与发现服务已就绪，正在第 6 信道广播并等待 iPhone 响应。" :
            awaitingProof ? "隔空投送服务已发布，正在等待对端确认双向通信。" :
            advertised ? "本机正在监听，收到发送请求时会请你确认。" :
            running ? _noteStatus ?? "发送一张测试便笺，试试确认接收和保存文件。" :
            selected is null ? "当前可启动本机测试，检查文件确认与保存流程。" :
            "开始接收后，将在所选接口上发布接收服务。");
        ToggleReceiver.Content = _operation ?? (WaitingForAx101 ? "停止等待" : running ? (advertised ? "停止接收" : "停止本机测试") :
            selected is null ? "启动本机测试" : "开始接收");
        // The switch reads "on" whenever the service is running, starting or
        // waiting for its link; its Content stays the action label for
        // tooltips and automation.
        ToggleReceiver.Tag = running || WaitingForAx101 || _operation == "正在启动" ? "On" : "Off";
        ToggleReceiver.ToolTip = ToggleReceiver.Content;
        Motion.SwapText(NetworkTitle, advertised ? "发现服务已发布" :
            _networkError is not null ? "接口检查失败" :
            selected is null ? "未检测到专用 AWDL 接口" : "已检测到专用 AWDL 接口", rise: 2);
        Motion.SwapText(NetworkHint, advertised ? "请在 iPhone 的隔空投送面板确认这台电脑是否出现。" :
            _networkError is not null ? _networkError :
            selected is null ? "当前 iPhone 的隔空投送无法发现这台电脑。你可以在本机体验接收流程。" :
            running ? "先停止本机测试，再开始接收以发布发现服务。" :
            "开始接收后，可在 iPhone 的隔空投送面板检查。", rise: 2);
        var adapter = _activeInterface ?? selected;
        EndpointText.Text = running
            ? FormatEndpoint(_activeInterface?.Address ?? IPAddress.Loopback, _server!.Port)
            : adapter is not null ? $"{adapter.Name}   ·   {adapter.Address}" : "";
        EndpointText.ToolTip = running
            ? $"{EndpointText.Text}\n本机证书指纹  {_server!.Fingerprint}"
            : EndpointText.Text;
        ApplyLook(busy ? ReceiverLook.Busy :
            startFailed ? ReceiverLook.Failed :
            running && !(waitingPeerOnWarmInterface || awaitingProof) ? ReceiverLook.Live :
            running || WaitingForAx101 ? ReceiverLook.Waiting :
            ReceiverLook.Off);
    }

    private static string FormatEndpoint(IPAddress address, int port) => new IPEndPoint(address, port).ToString();

    private void OnChangeFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "选择收件目录", Multiselect = false };
        _suppressAutoHide = true;
        try
        {
            if (DailyUserFiles.Context.Run(() =>
            {
                if (Directory.Exists(_workspace.SaveDirectory)) dialog.InitialDirectory = _workspace.SaveDirectory;
                return dialog.ShowDialog(this);
            }) != true) return;
        }
        catch (UnauthorizedAccessException ex) { SetNotice(DisplayText.Plain(ex.Message)); return; }
        finally { _suppressAutoHide = false; }
        _workspace.SaveDirectory = dialog.FolderName;
        SaveWorkspace(folderChanged: true);
        UpdateFolder();
        UpdateHistory();
    }

    private void UpdateFolder()
    {
        var dir = new DirectoryInfo(_workspace.SaveDirectory);
        FolderName.Text = dir.Name;
        FolderShort.Text = dir.Name;
        FolderPath.Text = dir.FullName;
        FolderPath.ToolTip = dir.FullName;
    }

    internal void OpenInbox() => OnOpenFolder(this, new RoutedEventArgs());

    private void OnOpenFolder(object sender, RoutedEventArgs e)
    {
        try
        {
            var folder = DailyUserFiles.Context.Run(() => Directory.CreateDirectory(_workspace.SaveDirectory));
            LaunchExplorer(folder.FullName, select: false);
        }
        catch (Exception ex) { SetNotice("无法打开收件目录。" + DisplayText.Plain(ex.Message)); }
    }

    private void OnRevealFile(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not Receipt receipt) return;
        try
        {
            if (!DailyUserFiles.Context.Run(() => File.Exists(receipt.FullPath) || Directory.Exists(receipt.FullPath)))
            {
                SetNotice($"原保存位置已找不到“{receipt.Name}”，文件可能已被移动或删除。");
                return;
            }
            LaunchExplorer(receipt.FullPath, select: true);
        }
        catch (Exception ex) { SetNotice("无法打开文件位置。" + DisplayText.Plain(ex.Message)); }
    }

    private static void LaunchExplorer(string path, bool select)
    {
        Process.Start(ReceiptFileAction.ExplorerCommand(path, select))?.Dispose();
    }

    private void RecordFiles(IReadOnlyList<string> files, string folder)
    {
        var time = DateTimeOffset.Now;
        var entries = new List<Receipt>();
        foreach (var file in files)
        {
            var path = Path.GetFullPath(file, folder);
            long? length = null;
            try { length = DailyUserFiles.Context.Run(() => new FileInfo(path).Length); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            entries.Add(new Receipt(path, time, length));
        }
        _workspace.History = entries.Concat(_workspace.History).Take(WorkspaceState.HistoryLimit).ToList();
        SaveWorkspace();
        UpdateHistory();
        UpdateFolder();
        if (entries.Count > 0)
        {
            var names = string.Join("、", entries.Select(e => e.Name));
            SetNotice($"已接收并保存 {entries.Count} 个文件：{names}", success: true);
            // Quiet arrival: a system notification instead of stealing focus.
            if (!IsVisible || _hiding) Notify?.Invoke("已收到 " + (entries.Count == 1 ? entries[0].Name : $"{entries.Count} 个文件"),
                entries.Count == 1 ? "已保存到「" + FolderName.Text + "」" : names);
        }
    }

    private void UpdateHistory()
    {
        NoHistory.Visibility = _workspace.History.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        RecentFiles.ItemsSource = _workspace.History;
        HistoryCount.Text = $"{_workspace.History.Count} 项记录";
    }

    private void SaveWorkspace(bool folderChanged = false)
    {
        try { _workspace.Save(folderChanged); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SetNotice($"无法保存本次工作区设置与记录。请检查“{WorkspaceState.SettingsPath}”的写入权限。"
                + DisplayText.Plain(ex.Message));
        }
    }

    private void AppendSessionProtocolEvent(string sessionId, string receiptsPath, string eventName, object? payload = null)
    {
        lock (_sessionReceiptLock)
        {
            var eventsPath = Path.ChangeExtension(receiptsPath, ".events.jsonl");
            var dir = Path.GetDirectoryName(eventsPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            using var writer = new StreamWriter(eventsPath, append: true, new UTF8Encoding(false));
            var entry = new
            {
                Utc = DateTimeOffset.UtcNow.ToString("o"),
                SessionId = sessionId,
                Event = eventName,
                Payload = payload
            };
            writer.WriteLine(JsonSerializer.Serialize(entry));
        }
    }

    private void RecordSentReceipt(ulong bindingToken, SendReceipt receipt)
    {
        if (_sessionId is null || _sessionReceiptsPath is null) return;
        AppendSessionProtocolEvent(_sessionId, _sessionReceiptsPath, "SenderReceipt", new
        {
            BindingToken = bindingToken.ToString(System.Globalization.CultureInfo.InvariantCulture),
            receipt.Origin, receipt.TransferId, receipt.LocalAddress, receipt.PeerAddress, receipt.PeerPort,
            receipt.PeerFingerprint, receipt.ReceiverName, receipt.UploadStatus, receipt.BytesSent,
            receipt.UploadStartedUtc, receipt.AcknowledgedUtc, receipt.Files
        });
    }

    private void AppendSessionReceipt(string sessionId, string receiptsPath, TransferCommitEvent evt)
    {
        if (evt.Origin != TransferOrigin.RemoteOnBoundLink || evt.Files.Count == 0) return;
        lock (_sessionReceiptLock)
        {
            var dir = Path.GetDirectoryName(receiptsPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            using var writer = new StreamWriter(receiptsPath, append: true, new UTF8Encoding(false));
            foreach (var f in evt.Files)
            {
                double? payloadMbps = evt.Timings is { UploadHeadersToCommitMs: > 0 } t
                    ? Math.Round((f.Bytes * 8.0 / 1_000_000.0) / (t.UploadHeadersToCommitMs / 1000.0), 3)
                    : null;
                double? wireMbps = evt.Timings is { UploadHeadersToCommitMs: > 0 } tw
                    ? Math.Round((tw.WireBodyBytes * 8.0 / 1_000_000.0) / (tw.UploadHeadersToCommitMs / 1000.0), 3)
                    : null;
                var record = new
                {
                    CommitId = Guid.NewGuid().ToString("N"),
                    SessionId = sessionId,
                    Origin = evt.Origin.ToString(),
                    evt.PeerAddress,
                    evt.PeerFingerprint,
                    evt.SenderName,
                    f.FileName,
                    f.FullPath,
                    f.Bytes,
                    f.Sha256,
                    CommittedUtc = f.CommittedUtc.ToString("o"),
                    ServiceAdvertisedUtc = _serviceAdvertisedUtc?.ToString("o"),
                    PeerProvenUtc = _peerProvenUtc?.ToString("o"),
                    PayloadMbps = payloadMbps,
                    WireMbps = wireMbps,
                    evt.Timings
                };
                writer.WriteLine(JsonSerializer.Serialize(record));
            }
        }
    }

    private void SetNotice(string? message, bool success = false)
    {
        int version = ++_noticeVersion;
        _noticeTimer.Stop();
        if (string.IsNullOrWhiteSpace(message))
        {
            if (Notice.Visibility != Visibility.Visible) return;
            _noticeHiding = true;
            Motion.To(Notice, OpacityProperty, 0, 160);
            Motion.To(NoticeScale, ScaleTransform.ScaleYProperty, 0, 220, completed: () =>
            {
                if (version != _noticeVersion) return;
                Notice.Visibility = Visibility.Collapsed;
                NoticeText.Text = "";
            });
            return;
        }
        NoticeText.Text = message;
        Notice.SetResourceReference(Border.BackgroundProperty, success ? "SuccessBack" : "WarningBack");
        NoticeText.SetResourceReference(TextBlock.ForegroundProperty, success ? "SuccessText" : "WarningText");
        NoticeIcon.Data = (Geometry)FindResource(success ? "IconCheck" : "IconInfo");
        if (_noticeHiding || Notice.Visibility != Visibility.Visible || NoticeScale.ScaleY < 1)
        {
            _noticeHiding = false;
            bool wasHidden = Notice.Visibility != Visibility.Visible;
            Notice.Visibility = Visibility.Visible;
            Motion.To(Notice, OpacityProperty, 1, 220, from: wasHidden ? 0 : null);
            Motion.To(NoticeScale, ScaleTransform.ScaleYProperty, 1, 260, from: wasHidden ? 0 : null);
        }
        else
        {
            Motion.To(NoticeText, OpacityProperty, 1, 220, from: 0.2);
        }
        if (success) _noticeTimer.Start();
    }

    private void OnDismissNotice(object sender, RoutedEventArgs e) => SetNotice(null);

    private static string[]? DroppedFiles(DragEventArgs e) =>
        e.Data.GetDataPresent(DataFormats.FileDrop) ? e.Data.GetData(DataFormats.FileDrop) as string[] : null;

    private void OnDragEnter(object sender, DragEventArgs e)
    {
        bool files = DroppedFiles(e) is { Length: > 0 } && !_closing;
        e.Effects = files ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
        if (files) ShowDropOverlay(true);
    }

    private void OnDragOver(object sender, DragEventArgs e)
    {
        e.Effects = DroppedFiles(e) is { Length: > 0 } && !_closing ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void OnDragLeave(object sender, DragEventArgs e)
    {
        // DragLeave also bubbles when the pointer crosses between children;
        // only hide when it actually leaves the window's client area.
        var p = e.GetPosition(this);
        if (p.X <= 2 || p.Y <= 2 || p.X >= ActualWidth - 2 || p.Y >= ActualHeight - 2) ShowDropOverlay(false);
    }

    private void OnDrop(object sender, DragEventArgs e)
    {
        ShowDropOverlay(false);
        if (DroppedFiles(e) is not { Length: > 0 } paths || _closing) return;
        e.Handled = true;
        Activate();
        ShowSender(paths);
    }

    private void OnReceiptMouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2 && (sender as FrameworkElement)?.DataContext is Receipt receipt)
        {
            OpenReceipt(receipt);
            e.Handled = true;
        }
    }

    private void OnOpenReceipt(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is Receipt receipt) OpenReceipt(receipt);
    }

    private void OpenReceipt(Receipt receipt)
    {
        try
        {
            if (!DailyUserFiles.Context.Run(() => File.Exists(receipt.FullPath)))
            {
                SetNotice($"原保存位置已找不到“{receipt.Name}”，文件可能已被移动或删除。");
                return;
            }
            Process.Start(ReceiptFileAction.OpenCommand(receipt.FullPath, _revealHistory))?.Dispose();
        }
        catch (Exception ex) { SetNotice("无法打开文件。" + DisplayText.Plain(ex.Message)); }
    }

    private void OnCopyPath(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not Receipt receipt) return;
        try { Clipboard.SetText(receipt.FullPath); }
        catch (Exception ex) { SetNotice("无法复制路径。" + DisplayText.Plain(ex.Message)); }
    }
}
