namespace MarcoDrop.Bluetooth;

public enum WakeStatus
{
    Detected, TimedOut, Cancelled, Busy, NoAdapter, RadioOff, Unsupported, PermissionDenied, Failed
}

public sealed record WakeObservation(WakeStatus Status, string Detail);

/// <summary>One foreground, passive observation. Constructing a listener does not access the radio.</summary>
public sealed class AirDropWakeListener
{
    public static readonly TimeSpan MaximumDuration = TimeSpan.FromSeconds(30);
    private readonly Func<CancellationToken, Task<WakeObservation>> scan;
    private int listening;

    public AirDropWakeListener() : this(WindowsWakeScan.ListenAsync) { }

    internal AirDropWakeListener(Func<CancellationToken, Task<WakeObservation>> scan) => this.scan = scan;

    public async Task<WakeObservation> ListenAsync(TimeSpan duration, CancellationToken cancellationToken = default)
    {
        if (duration <= TimeSpan.Zero || duration > MaximumDuration)
            throw new ArgumentOutOfRangeException(nameof(duration));
        if (cancellationToken.IsCancellationRequested)
            return Cancelled();
        if (Interlocked.CompareExchange(ref listening, 1, 0) != 0)
            return new(WakeStatus.Busy, "已有一次蓝牙信号检测正在进行。");

        try
        {
            using var deadline = new CancellationTokenSource(duration);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
            try
            {
                var result = await scan(linked.Token).ConfigureAwait(false);
                return cancellationToken.IsCancellationRequested ? Cancelled() : result;
            }
            catch (OperationCanceledException) when (linked.IsCancellationRequested)
            {
                return cancellationToken.IsCancellationRequested ? Cancelled() :
                    new(WakeStatus.TimedOut, "本次检测期间未观察到隔空投送发送广播。");
            }
        }
        catch (UnauthorizedAccessException)
        {
            return new(WakeStatus.PermissionDenied, "Windows 拒绝了蓝牙检测权限。");
        }
        catch (NotSupportedException)
        {
            return new(WakeStatus.Unsupported, "此系统或适配器不支持低功耗蓝牙检测。");
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return Failure(error);
        }
        finally
        {
            Volatile.Write(ref listening, 0);
        }
    }

    private static WakeObservation Cancelled() => new(WakeStatus.Cancelled, "已取消蓝牙信号检测。");

    internal static WakeObservation Failure(Exception error) =>
        new(WakeStatus.Failed, $"Windows 蓝牙检测失败（0x{error.HResult:X8}）。");
}
