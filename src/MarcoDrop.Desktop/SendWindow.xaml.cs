using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using MarcoDrop.Discovery;
using MarcoDrop.Protocol;
using MarcoDrop.Bluetooth;
using Microsoft.Win32;

namespace MarcoDrop.Desktop;

internal record SelectedFile(string FullPath)
{
    public string Name => DisplayText.Plain(Path.GetFileName(FullPath));
    public string Extension => FileKind.Label(FullPath);
    public string Kind => FileKind.Of(FullPath);
    public string Size
    {
        get
        {
            try { return Receipt.FormatBytes(DailyUserFiles.Context.Run(() => new FileInfo(FullPath).Length)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return ""; }
        }
    }
}

internal record DiscoveredReceiver(AirDropPeer Peer, AirDropDiscoveredReceiver Confirmed)
{
    public string Label => DisplayText.Plain(Confirmed.Name);
}

public partial class SendWindow : Window
{
    private readonly Ax101DiscoveryControl radio;
    private readonly Action<bool> requestRadio;
    private readonly string serviceInstance;
    private readonly Action<ulong, SendReceipt> recordReceipt;
    private readonly Action<string> reportDiscovery;
    private readonly Func<string[], Task<string>>? openDaily;
    private bool openingDaily;
    private readonly AirDropWakePublisher wakePublisher = new();
    private AwdlInterface? adapter;
    private ulong generation;
    private string[] files = [];
    private CancellationTokenSource? operation;
    private CancellationTokenSource? finishBrowse;
    private Task running = Task.CompletedTask;
    private bool sending, closing, allowClose, lostBinding;

    internal SendWindow(Ax101DiscoveryControl radio, Action<bool> requestRadio, string serviceInstance,
        Action<ulong, SendReceipt> recordReceipt, Action<string> reportDiscovery, Func<string[], Task<string>>? openDaily = null)
    {
        this.radio = radio;
        this.requestRadio = requestRadio;
        this.serviceInstance = serviceInstance;
        this.recordReceipt = recordReceipt;
        this.reportDiscovery = reportDiscovery;
        this.openDaily = openDaily;
        InitializeComponent();
        if (openDaily != null)
        {
            FindLabel.Text = "开启无线会话";
            System.Windows.Automation.AutomationProperties.SetName(FindDevices, FindLabel.Text);
            FindDevices.ToolTip = "已开启时会切换到无线会话。首次开启会请求管理员确认，关闭会话后恢复 Wi-Fi。";
        }
        Backdrop.Attach(this);
        var textProperty = DependencyPropertyDescriptor.FromProperty(TextBlock.TextProperty, typeof(TextBlock));
        textProperty.AddValueChanged(SendStatus, OnStatusChanged);
        Closed += (_, _) => textProperty.RemoveValueChanged(SendStatus, OnStatusChanged);
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == System.Windows.Input.Key.O && System.Windows.Input.Keyboard.Modifiers == System.Windows.Input.ModifierKeys.Control)
            {
                OnChooseFiles(this, e);
                e.Handled = true;
            }
        };
        UpdatePlaceholders();
    }

    private string lastStatusStage = "";
    private bool searchPulse;

    private void OnStatusChanged(object? sender, EventArgs args)
    {
        // Only upload byte counts can change while a status message describes the same phase.
        string text = SendStatus.Text;
        string stage = text.StartsWith("正在发送到「", StringComparison.Ordinal) ? "正在发送" : text;
        if (stage != lastStatusStage && IsLoaded) Motion.To(SendStatus, OpacityProperty, 1, 220, from: 0.2);
        lastStatusStage = stage;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        Motion.Enter(Body, rise: 14, ms: 420);
    }

    private void OnCloseWindow(object sender, RoutedEventArgs e) => Close();

    private void OnHeaderMouseDown(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (e.ChangedButton != System.Windows.Input.MouseButton.Left || e.ClickCount != 1) return;
        try { DragMove(); } catch (InvalidOperationException) { }
    }

    private void OnPeerDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left && sender is ListBoxItem { IsSelected: true } && SendAction.IsEnabled)
        {
            e.Handled = true;
            OnSend(SendAction, e);
        }
    }

    internal bool SelectFiles(string[] paths)
    {
        if (closing || sending) return false;
        try { files = ShellFiles.Validate(paths); }
        catch (Exception ex) { SendStatus.Text = DisplayText.Plain(ex.Message); return false; }
        ShowFiles();
        if (operation is null && PeerItems.Items.Count == 0) SendStatus.Text = openDaily != null ?
            "文件已选好。点「开启无线会话」查找接收设备。" : "文件已选好。点「查找设备」搜索附近的 iPhone。";
        UpdateButtons();
        return true;
    }

    private bool AddFiles(string[] paths) =>
        SelectFiles(files.Concat(paths).Distinct(StringComparer.OrdinalIgnoreCase).ToArray());

    private void ShowFiles()
    {
        FileItems.ItemsSource = files.Select(path => new SelectedFile(path)).ToArray();
        FileTitle.Text = files.Length == 0 ? "待发送文件" : $"待发送文件 · {files.Length}";
    }

    private void OnRemoveFile(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is SelectedFile file) RemoveFile(file);
    }

    private void OnFileKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Delete && FileItems.SelectedItem is SelectedFile file)
        {
            RemoveFile(file);
            e.Handled = true;
        }
    }

    private void RemoveFile(SelectedFile file)
    {
        if (closing || sending) return;
        files = files.Where(path => !string.Equals(path, file.FullPath, StringComparison.OrdinalIgnoreCase)).ToArray();
        ShowFiles();
        if (files.Length == 0 && operation is null) SendStatus.Text = "选择文件，然后查找附近的 iPhone。";
        UpdateButtons();
    }

    private void OnChooseFiles(object sender, RoutedEventArgs e)
    {
        if (closing || sending) return;
        var dlg = new OpenFileDialog { Title = "选择要隔空投送的文件", Multiselect = true, CheckFileExists = true };
        try
        {
            if (DailyUserFiles.Context.Run(() => dlg.ShowDialog(this)) == true) AddFiles(dlg.FileNames);
        }
        catch (UnauthorizedAccessException ex) { SendStatus.Text = DisplayText.Plain(ex.Message); }
    }

    // ------------------------------------------------------------ drag & drop

    private static string[]? DroppedFiles(DragEventArgs e) =>
        e.Data.GetDataPresent(DataFormats.FileDrop) ? e.Data.GetData(DataFormats.FileDrop) as string[] : null;

    private bool CanDrop(DragEventArgs e) => !closing && !sending && DroppedFiles(e) is { Length: > 0 };

    private void OnDragEnter(object sender, DragEventArgs e)
    {
        bool ok = CanDrop(e);
        e.Effects = ok ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
        if (ok) Motion.To(FileDropHint, OpacityProperty, 1, 160);
    }

    private void OnDragOver(object sender, DragEventArgs e)
    {
        e.Effects = CanDrop(e) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void OnDragLeave(object sender, DragEventArgs e)
    {
        var p = e.GetPosition(this);
        if (p.X <= 2 || p.Y <= 2 || p.X >= ActualWidth - 2 || p.Y >= ActualHeight - 2)
            Motion.To(FileDropHint, OpacityProperty, 0, 160);
    }

    private void OnDrop(object sender, DragEventArgs e)
    {
        Motion.To(FileDropHint, OpacityProperty, 0, 200);
        if (!CanDrop(e)) return;
        e.Handled = true;
        AddFiles(DroppedFiles(e)!);
    }

    // ---------------------------------------------------------- placeholders

    // Placeholders leave immediately (the incoming list rows animate in on
    // their own) and fade back in when the list empties again.
    private static void Reveal(UIElement element, bool show)
    {
        bool visible = element.Visibility == Visibility.Visible;
        if (show == visible) return;
        if (show)
        {
            element.Visibility = Visibility.Visible;
            Motion.To(element, OpacityProperty, 1, 240, from: 0);
        }
        else
        {
            element.BeginAnimation(OpacityProperty, null);
            element.Visibility = Visibility.Collapsed;
        }
    }

    private void UpdatePlaceholders()
    {
        Reveal(FileEmpty, files.Length == 0 && !sending);
        bool searching = operation is not null && !sending;
        Reveal(PeerEmpty, PeerItems.Items.Count == 0);
        Motion.SwapText(PeerEmptyTitle, sending ? "正在发送" : searching ? "正在查找附近设备…" : "附近设备会显示在这里");
        Motion.SwapText(PeerEmptyHint, searching ? "请保持 iPhone 解锁，并停留在隔空投送列表" :
            "请解锁 iPhone，并在隔空投送中选择「所有人」");
        if (searching == searchPulse) return;
        searchPulse = searching;
        var scale = (ScaleTransform)SearchPulse.RenderTransform;
        if (searching)
        {
            var period = TimeSpan.FromSeconds(1.8);
            var grow = new DoubleAnimation(0.7, 1.35, period) { RepeatBehavior = RepeatBehavior.Forever, EasingFunction = Motion.EaseOut };
            scale.BeginAnimation(ScaleTransform.ScaleXProperty, grow);
            scale.BeginAnimation(ScaleTransform.ScaleYProperty, grow);
            SearchPulse.BeginAnimation(OpacityProperty, new DoubleAnimation(0.8, 0, period) { RepeatBehavior = RepeatBehavior.Forever });
        }
        else
        {
            scale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
            scale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
            Motion.To(SearchPulse, OpacityProperty, 0, 200);
        }
    }

    private async void OnFind(object sender, RoutedEventArgs e)
    {
        if (openDaily == null) { BeginSearch(); return; }
        if (openingDaily || closing) return;
        openingDaily = true;
        UpdateButtons();
        try { SendStatus.Text = await openDaily(files); }
        finally { openingDaily = false; UpdateButtons(); }
    }

    internal void BeginSearch()
    {
        if (operation is not null || closing) return;
        ClearPeers();
        lostBinding = false;
        operation = new CancellationTokenSource();
        reportDiscovery("查找开始");
        running = SearchAsync(operation);
    }

    private async Task SearchAsync(CancellationTokenSource source)
    {
        bool found = false;
        using var wakeStop = CancellationTokenSource.CreateLinkedTokenSource(source.Token);
        Task wake = Task.CompletedTask;
        try
        {
            requestRadio(true);
            UpdateButtons();
            SendStatus.Text = "正在等待 MarcoDrop 的 AX101 直连链路。请解锁 iPhone，在隔空投送中选择「所有人，10 分钟」。";
            WakeHint.Visibility = Visibility.Collapsed;
            wake = WakeDuringSearchAsync(source, wakeStop.Token);
            var wait = Stopwatch.StartNew();
            while (adapter is null)
            {
                source.Token.ThrowIfCancellationRequested();
                var available = await Task.Run(AwdlInterfaces.FindAvailable, source.Token);
                source.Token.ThrowIfCancellationRequested();
                var candidate = available.FirstOrDefault(item =>
                    AwdlInterfaces.IsAx101(item.Id, item.Name) && radio.BindingFor(item) != 0);
                if (candidate is not null)
                {
                    ulong token = radio.BindingFor(candidate);
                    if (token != 0)
                    {
                        adapter = candidate;
                        generation = token;
                        SendStatus.Text = "正在直连链路上查找可接收隔空投送的设备…";
                        reportDiscovery($"AX101 就绪，接口 {candidate.Index}，绑定 {token}");
                        var verified = await SearchOnLinkAsync(candidate, token, source.Token);
                        source.Token.ThrowIfCancellationRequested();
                        if (radio.BindingFor(candidate) != token) throw new IOException("AX101 对端已更换，请重新查找。");
                        found = verified.Count != 0;
                        if (found) SendStatus.Text = "选择接收设备后点「发送」。";
                        break;
                    }
                }
                if (wait.Elapsed >= TimeSpan.FromSeconds(60))
                {
                    SendStatus.Text = "AX101 独立直连链路尚未就绪。" + DisplayText.Plain(radio.LinkError ??
                        "需要 MarcoDrop 无线后端建立连接后才能向 iPhone 发送。");
                    break;
                }
                await Task.Delay(750, source.Token);
            }
        }
        catch (OperationCanceledException) when (source.IsCancellationRequested)
        { SendStatus.Text = lostBinding ? "AX101 对端已断开，请重新查找。" : "已取消查找。"; }
        catch (Exception ex) { SendStatus.Text = "查找失败。" + DisplayText.Plain(ex.Message); }
        finally
        {
            wakeStop.Cancel();
            await wake;
            reportDiscovery($"查找结束：{SendStatus.Text}");
            if (!found || source.IsCancellationRequested) { ClearPeers(); requestRadio(false); }
            EndOperation(source);
        }
    }

    private async Task<List<DiscoveredReceiver>> SearchOnLinkAsync(AwdlInterface candidate, ulong token,
        CancellationToken cancellationToken)
    {
        var verified = new List<DiscoveredReceiver>();
        var confirmedAddresses = new HashSet<IPAddress>();
        var declined = new HashSet<IPAddress>();
        var invalid = new HashSet<IPEndPoint>();
        var attempts = new Dictionary<IPEndPoint, (int Count, long NextAttemptMs)>();
        bool sawEndpoints = false;
        var clock = Stopwatch.StartNew();
        using var browse = radio.StartReceiverBrowse(candidate, token, localInstanceId: serviceInstance, diagnosticLog: reportDiscovery);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        finishBrowse = deadline;
        deadline.CancelAfter(TimeSpan.FromSeconds(66));
        try
        {
            while (true)
            {
                deadline.Token.ThrowIfCancellationRequested();
                var peers = browse.Snapshot();
                if (peers.Count > 0 && !sawEndpoints)
                {
                    sawEndpoints = true;
                    SendStatus.Text = "正在向附近设备确认名称和接收状态…";
                }
                long now = clock.ElapsedMilliseconds;
                foreach (var service in peers.DistinctBy(p => p.Endpoint)
                    .Where(p => !declined.Contains(p.Endpoint.Address) && !confirmedAddresses.Contains(p.Endpoint.Address) &&
                        !invalid.Contains(p.Endpoint) && attempts.GetValueOrDefault(p.Endpoint).NextAttemptMs <= now)
                    .OrderBy(p => attempts.GetValueOrDefault(p.Endpoint).Count).Take(2))
                {
                    var ep = service.Endpoint;
                    if (declined.Contains(ep.Address) || confirmedAddresses.Contains(ep.Address)) continue;
                    var result = await AirDropSender.ProbeReceiverAsync(candidate.Address, ep,
                        Environment.MachineName, serviceInstance, deadline.Token,
                        (target, port) => Lease(candidate, token, target, port));
                    int count = attempts.GetValueOrDefault(ep).Count + 1;
                    attempts[ep] = (count, clock.ElapsedMilliseconds + Math.Min(12000, 2000L << Math.Min(count - 1, 3)));
                    reportDiscovery($"/Discover {ep}：{result.Outcome}");
                    if (result.Outcome == DiscoverOutcome.Refused) declined.Add(ep.Address);
                    if (result.Outcome == DiscoverOutcome.InvalidReply) invalid.Add(ep);
                    if (result.Receiver is not null)
                    {
                        confirmedAddresses.Add(ep.Address);
                        verified.Add(new(service, result.Receiver));
                        var selected = PeerItems.SelectedItem;
                        PeerItems.ItemsSource = verified.ToArray();
                        PeerItems.SelectedItem = selected ?? verified[0];
                        SendStatus.Text = "可以选择接收设备并发送。仍在查找附近设备…";
                        UpdateButtons();
                    }
                }
                if (now >= 60_000) break;
                await Task.Delay(750, deadline.Token);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested) { }
        finally { finishBrowse = null; }
        cancellationToken.ThrowIfCancellationRequested();
        if (verified.Count == 0)
            SendStatus.Text = !sawEndpoints ? "AX101 已连接，但尚未发现 iPhone 的接收服务。保持 iPhone 解锁并开启「所有人，10 分钟」后，再点查找。"
                : declined.Count != 0 ? "附近设备拒绝了发现请求。请核对 iPhone 的隔空投送接收设置。"
                : "已找到候选端点，但对端未返回可接收的设备名称。";
        return verified;
    }

    private async Task WakeDuringSearchAsync(CancellationTokenSource search, CancellationToken token)
    {
        bool finished = false;
        void Update(WakePublishUpdate value)
        {
            if (closing || operation != search) return;
            bool unavailable = value.State is WakePublishState.Unavailable or WakePublishState.Busy;
            WakeHint.Text = unavailable ? value.Detail + "可在 iPhone「照片 → 分享 → 隔空投送」打开设备列表，继续查找。" : value.Detail;
            WakeHint.Visibility = WakeHint.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        }
        var progress = new Progress<WakePublishUpdate>(update =>
        {
            if (!finished && !token.IsCancellationRequested) Update(update);
        });
        try
        {
            while (!token.IsCancellationRequested)
            {
                var result = await wakePublisher.PublishAsync(AirDropWakePublisher.MaximumDuration, progress, token);
                if (token.IsCancellationRequested) break;
                Update(result);
                reportDiscovery($"蓝牙唤醒：{result.State}");
                await Task.Delay(TimeSpan.FromSeconds(1), token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally { finished = true; }
    }

    private async void OnSend(object sender, RoutedEventArgs e)
    {
        if (closing || sending || PeerItems.SelectedItem is not DiscoveredReceiver item) return;
        if (finishBrowse is not null)
        {
            finishBrowse.Cancel();
            await running;
        }
        if (operation is not null || closing || adapter is null || files.Length == 0) return;
        if (radio.BindingFor(adapter) != generation || !item.Confirmed.IsCurrent) { CheckBinding(); return; }
        sending = true;
        lostBinding = false;
        operation = new CancellationTokenSource();
        running = SendAsync(adapter, generation, item, operation);
    }

    private IDisposable Lease(AwdlInterface current, ulong token, IPEndPoint endpoint, int localPort)
    {
        if (radio.BindingFor(current) != token) throw new IOException("AX101 对端已更换。");
        return radio.OpenOutbound(current, token, endpoint, localPort);
    }

    private async Task SendAsync(AwdlInterface current, ulong token, DiscoveredReceiver item, CancellationTokenSource source)
    {
        try
        {
            UpdateButtons();
            WakeHint.Visibility = Visibility.Collapsed;
            TransferProgress.Visibility = Visibility.Visible;
            TransferProgress.IsIndeterminate = true;
            SendStatus.Text = "正在连接接收设备…";
            var progress = new Progress<SendProgress>(update =>
            {
                if (operation != source || closing || source.IsCancellationRequested) return;
                string name = DisplayText.Plain(update.ReceiverName ?? item.Confirmed.Name);
                SendStatus.Text = update.Stage switch
                {
                    SendStage.Connecting => "正在连接接收设备…",
                    SendStage.Discovering => "正在确认接收设备…",
                    SendStage.AwaitingAcceptance => $"等待「{name}」接受文件…",
                    SendStage.Uploading => $"正在发送到「{name}」 · {Receipt.FormatBytes(update.BytesSent)} / {Receipt.FormatBytes(update.TotalBytes)}",
                    SendStage.AwaitingReceipt => $"等待「{name}」确认接收…",
                    _ => SendStatus.Text
                };
                TransferProgress.IsIndeterminate = update.Stage != SendStage.Uploading || update.TotalBytes <= 0;
                if (!TransferProgress.IsIndeterminate)
                    Motion.Progress(TransferProgress, Math.Clamp(100d * update.BytesSent / update.TotalBytes, 0, 100));
            });
            var selectedFiles = files;
            // Keep file opens, compression and TLS off the dispatcher. Progress<T>
            // above posts back to it, and the scoped radio lease has no UI affinity.
            var receipt = await Task.Run(() => AirDropSender.SendCoreAsync(current.Address, item.Peer.Endpoint, Environment.MachineName, selectedFiles,
                progress, source.Token, openOutbound: (ep, port) => Lease(current, token, ep, port),
                peerSupportsDvZip: item.Peer.SupportsDvZip, senderServiceId: serviceInstance, discovered: item.Confirmed,
                fileAccess: DailyUserFiles.Context, preferSmallerBlocks: AwdlInterfaces.IsAx101(current.Id, current.Name)), source.Token);
            SendStatus.Text = $"「{DisplayText.Plain(receipt.ReceiverName)}」已确认接收 {receipt.Files.Count} 个文件。";
            try { recordReceipt(token, receipt); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            { SendStatus.Text += " 会话记录写入失败。" + DisplayText.Plain(ex.Message); }
        }
        catch (OperationCanceledException) when (source.IsCancellationRequested)
        { SendStatus.Text = lostBinding ? "AX101 连接已断开，未收到接收确认。" : "已取消发送，未收到接收确认。"; }
        catch (Exception ex) { SendStatus.Text = "发送未完成。" + DisplayText.Plain(ex.Message); }
        finally
        {
            sending = false;
            TransferProgress.Visibility = Visibility.Collapsed;
            Motion.ResetProgress(TransferProgress);
            ClearPeers();
            requestRadio(false);
            EndOperation(source);
        }
    }

    internal void CheckBinding()
    {
        if (closing || adapter is null) return;
        if (radio.BindingFor(adapter) == generation)
        {
            if (operation is not null || PeerItems.ItemsSource is not IReadOnlyList<DiscoveredReceiver> peers ||
                peers.All(item => item.Confirmed.IsCurrent)) return;
            var remaining = peers.Where(item => item.Confirmed.IsCurrent).ToArray();
            if (remaining.Length > 0)
            {
                PeerItems.ItemsSource = remaining;
                PeerItems.SelectedIndex = 0;
            }
            else
            {
                ClearPeers();
                requestRadio(false);
                SendStatus.Text = "设备发现记录已过期，请重新查找。";
            }
            UpdateButtons();
            return;
        }
        lostBinding = true;
        operation?.Cancel();
        if (operation is not null) return;
        ClearPeers();
        requestRadio(false);
        SendStatus.Text = "AX101 对端已断开，请重新查找。";
        UpdateButtons();
    }

    private void ClearPeers()
    {
        adapter = null;
        generation = 0;
        PeerItems.ItemsSource = null;
    }

    private void EndOperation(CancellationTokenSource source)
    {
        operation = null;
        source.Dispose();
        UpdateButtons();
    }

    private void OnPeerChanged(object sender, SelectionChangedEventArgs e) => UpdateButtons();

    private void UpdateButtons()
    {
        if (!IsInitialized) return;
        ChooseFiles.IsEnabled = !sending && !closing;
        FindDevices.IsEnabled = operation is null && !openingDaily && !closing;
        PeerItems.IsEnabled = !sending && !closing;
        SendAction.IsEnabled = !closing && (operation is null || finishBrowse is not null) &&
            files.Length != 0 && PeerItems.SelectedItem is not null;
        CancelAction.Visibility = operation is null ? Visibility.Collapsed : Visibility.Visible;
        UpdatePlaceholders();
    }

    private void OnCancel(object sender, RoutedEventArgs e) => operation?.Cancel();


    internal async Task StopAndCloseAsync()
    {
        if (!allowClose)
        {
            closing = true;
            operation?.Cancel();
            await running;
            requestRadio(false);
            if (allowClose) return;
            allowClose = true;
        }
        if (IsLoaded) Close();
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (allowClose) return;
        e.Cancel = true;
        if (closing) return;
        closing = true;
        operation?.Cancel();
        await Dispatcher.Yield(DispatcherPriority.Background);
        await StopAndCloseAsync();
    }
}
