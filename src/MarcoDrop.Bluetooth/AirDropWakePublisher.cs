using System.Security.Cryptography;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Storage.Streams;

namespace MarcoDrop.Bluetooth;

public enum WakePublishState { Waiting, Started, Unavailable, Finished, Cancelled, Busy }
public sealed record WakePublishUpdate(WakePublishState State, string Detail);

internal interface IWakePublication : IDisposable
{
    event Action<WakePublishUpdate>? Changed;
    void Start();
    void Stop();
}

/// <summary>A short, user-initiated advertisement for Everyone-mode receivers.</summary>
public sealed class AirDropWakePublisher
{
    public static readonly TimeSpan MaximumDuration = TimeSpan.FromSeconds(10);
    private readonly Func<IWakePublication> create;
    private int publishing;

    public AirDropWakePublisher() : this(() => new WindowsWakePublication()) { }
    internal AirDropWakePublisher(Func<IWakePublication> create) => this.create = create;

    public async Task<WakePublishUpdate> PublishAsync(TimeSpan duration, IProgress<WakePublishUpdate>? progress,
        CancellationToken cancellationToken)
    {
        if (duration <= TimeSpan.Zero || duration > MaximumDuration) throw new ArgumentOutOfRangeException(nameof(duration));
        if (cancellationToken.IsCancellationRequested) return new(WakePublishState.Cancelled, "");
        if (Interlocked.CompareExchange(ref publishing, 1, 0) != 0)
            return new(WakePublishState.Busy, "已有一次蓝牙唤醒正在进行。");
        try
        {
            using var publisher = create();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(duration);
            var terminal = new TaskCompletionSource<WakePublishUpdate>(TaskCreationOptions.RunContinuationsAsynchronously);
            int started = 0;
            void Changed(WakePublishUpdate update)
            {
                if (update.State == WakePublishState.Started) Interlocked.Exchange(ref started, 1);
                if (update.State is WakePublishState.Unavailable or WakePublishState.Finished) terminal.TrySetResult(update);
                else if (!deadline.IsCancellationRequested) progress?.Report(update);
            }
            publisher.Changed += Changed;
            try
            {
                if (deadline.IsCancellationRequested) return new(WakePublishState.Cancelled, "");
                publisher.Start();
                try
                {
                    var result = await terminal.Task.WaitAsync(deadline.Token).ConfigureAwait(false);
                    return result.State == WakePublishState.Finished ? new(WakePublishState.Unavailable, "Windows 提前停止了蓝牙广播。") : result;
                }
                catch (OperationCanceledException) when (deadline.IsCancellationRequested)
                {
                    if (cancellationToken.IsCancellationRequested) return new(WakePublishState.Cancelled, "");
                    return Volatile.Read(ref started) != 0 ? new(WakePublishState.Finished, "") :
                        new(WakePublishState.Unavailable, "Windows 未能在本次查找期间开始蓝牙广播。");
                }
            }
            finally
            {
                try
                {
                    publisher.Stop();
                    await terminal.Task.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
                finally { publisher.Changed -= Changed; }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new(WakePublishState.Unavailable, ex is TimeoutException ? "Windows 尚未确认蓝牙广播已停止。" :
                $"Windows 蓝牙广播不可用（0x{ex.HResult:X8}）。");
        }
        finally { Volatile.Write(ref publishing, 0); }
    }
}

internal sealed class WindowsWakePublication : IWakePublication
{
    private static int nextPayloadMode;
    private readonly BluetoothLEAdvertisementPublisher publisher = new();
    private bool startRequested;
    public event Action<WakePublishUpdate>? Changed;

    // Owly's public Everyone-mode V3 format at 658980a, crates/owly-airdrop/src/proto/ble.rs.
    // The manufacturer ID is supplied to WinRT separately; no contact hashes or account data.
    internal static byte[] AnonymousData(ReadOnlySpan<byte> tag)
    {
        if (tag.Length != 3) throw new ArgumentOutOfRangeException(nameof(tag));
        byte[] data = new byte[20];
        data[0] = 5; data[1] = 18; data[2] = 0x40;
        tag.CopyTo(data.AsSpan(3, 3));
        data[10] = 3;
        return data;
    }

    // Legacy Everyone-mode V1 AirDrop beacon (version/flag byte = 0x01 at offset 10) for older/strict scanners.
    internal static byte[] LegacyEveryoneData()
    {
        byte[] data = new byte[20];
        data[0] = 5; data[1] = 18; data[10] = 1;
        return data;
    }

    internal WindowsWakePublication()
    {
        bool useLegacy = (Interlocked.Increment(ref nextPayloadMode) & 1) == 0;
        byte[] payload = useLegacy ? LegacyEveryoneData() : AnonymousData(RandomNumberGenerator.GetBytes(3));
        using var writer = new DataWriter();
        writer.WriteBytes(payload);
        publisher.Advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(0x004c, writer.DetachBuffer()));
        publisher.StatusChanged += StatusChanged;
    }

    private void StatusChanged(BluetoothLEAdvertisementPublisher sender, BluetoothLEAdvertisementPublisherStatusChangedEventArgs change)
    {
        var update = change.Status switch
        {
            BluetoothLEAdvertisementPublisherStatus.Started => new WakePublishUpdate(WakePublishState.Started, "正在短时发送匿名蓝牙唤醒信号。"),
            BluetoothLEAdvertisementPublisherStatus.Waiting => new(WakePublishState.Waiting, "正在等待 Windows 分配蓝牙广播时隙。"),
            BluetoothLEAdvertisementPublisherStatus.Aborted => new(WakePublishState.Unavailable, $"Windows 拒绝或中止了蓝牙广播（{change.Error}）。"),
            BluetoothLEAdvertisementPublisherStatus.Stopped => new(WakePublishState.Finished, ""),
            _ => null
        };
        if (update is not null) Changed?.Invoke(update);
    }

    public void Start()
    {
        startRequested = true;
        publisher.Start();
    }
    public void Stop()
    {
        if (!startRequested || publisher.Status == BluetoothLEAdvertisementPublisherStatus.Stopped)
            Changed?.Invoke(new(WakePublishState.Finished, ""));
        else if (publisher.Status == BluetoothLEAdvertisementPublisherStatus.Aborted)
            Changed?.Invoke(new(WakePublishState.Unavailable, "Windows 已中止蓝牙广播。"));
        else if (publisher.Status != BluetoothLEAdvertisementPublisherStatus.Stopping)
            publisher.Stop();
    }
    public void Dispose() => publisher.StatusChanged -= StatusChanged;
}
