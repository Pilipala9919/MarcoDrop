using System.Runtime.InteropServices.WindowsRuntime;
using MarcoDrop.Bluetooth;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;

if (args is ["--listen"])
{
    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
    var observation = await new AirDropWakeListener().ListenAsync(AirDropWakeListener.MaximumDuration, stop.Token);
    Console.WriteLine($"{observation.Status} {observation.Detail}");
    return 0;
}
if (args.Length != 0)
{
    Console.Error.WriteLine("Use no arguments for offline checks, or --listen for a 30-second passive observation.");
    return 2;
}

// Only synthetic advertisement objects are created in the offline suite.
var wake = new byte[20];
wake[0] = 0x05;
wake[1] = 18;
wake[10] = 3;
Check(Matches(0x004c, wake), "Apple AirDrop header");
Check(!Matches(0x0006, wake), "company filtering");
Check(Matches(0x004c, [0x10, 0x01, 0xff, .. wake]), "wake after another TLV");
Check(!Matches(0x004c, wake[..^1]), "truncated wake");
Check(!Matches(0x004c, [0x10, 0x14, .. wake]), "nested header is not a TLV");
Check(!Matches(0x004c, [0x05, 0x01, 0x00]), "incorrect size");
Check(!Matches(0x004c, [0x10]), "partial header");
Check(!Matches(0x004c, []), "empty section");
Check(WindowsWakeScan.HasWakeHeader(25, offset => offset switch
{
    0 => 0x10, 1 => 3, 5 => 0x05, 6 => 18,
    _ => throw new Exception("The parser accessed a payload byte.")
}), "only header bytes are accessed");

int starts = 0, stops = 0;
var listener = new AirDropWakeListener(async token =>
{
    Interlocked.Increment(ref starts);
    try
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, token);
        throw new InvalidOperationException("Fake scan returned without cancellation.");
    }
    finally { Interlocked.Increment(ref stops); }
});
var duration = TimeSpan.FromSeconds(2);
Check(starts == 0, "idle constructor");
using (var stop = new CancellationTokenSource())
{
    var pending = listener.ListenAsync(duration, stop.Token);
    Check((await listener.ListenAsync(duration)).Status == WakeStatus.Busy, "concurrent request");
    stop.Cancel();
    Check((await pending).Status == WakeStatus.Cancelled, "cancel scanning");
    Check((await listener.ListenAsync(duration, stop.Token)).Status == WakeStatus.Cancelled, "pre-cancelled");
    Check(starts == 1 && stops == 1, "stop releases scanner and pre-cancellation never starts it");
}
Check((await listener.ListenAsync(TimeSpan.FromMilliseconds(30))).Status == WakeStatus.TimedOut, "bounded wait");
Check(starts == 2 && stops == 2, "second scan is released");
foreach (var invalid in new[] { TimeSpan.Zero, TimeSpan.FromSeconds(31) })
{
    try { await listener.ListenAsync(invalid); throw new Exception("Accepted invalid duration"); }
    catch (ArgumentOutOfRangeException) { }
}

var unavailable = new AirDropWakeListener(_ => Task.FromResult(new WakeObservation(WakeStatus.NoAdapter, "fixture")));
Check((await unavailable.ListenAsync(duration)).Status == WakeStatus.NoAdapter, "missing adapter");
var detection = new AirDropWakeListener(_ => Task.FromResult(new WakeObservation(WakeStatus.Detected, "fixture")));
Check((await detection.ListenAsync(duration)).Status == WakeStatus.Detected, "detection");
var denied = new AirDropWakeListener(_ => throw new UnauthorizedAccessException());
Check((await denied.ListenAsync(duration)).Status == WakeStatus.PermissionDenied, "access denied");
Check(WindowsWakeScan.StoppedReason(BluetoothError.RadioNotAvailable).Status == WakeStatus.RadioOff, "radio off");
Check(WindowsWakeScan.StoppedReason(BluetoothError.OtherError).Status == WakeStatus.Failed, "unexpected stop");
byte[] anonymous = WindowsWakePublication.AnonymousData([0xa1, 0xb2, 0xc3]);
Check(Convert.ToHexString(anonymous) == "051240A1B2C30000000003000000000000000000" &&
    Matches(0x004c, anonymous), "anonymous everyone advertisement wire image");
byte[] legacyEveryone = WindowsWakePublication.LegacyEveryoneData();
Check(Convert.ToHexString(legacyEveryone) == "0512000000000000000001000000000000000000" &&
    Matches(0x004c, legacyEveryone), "legacy everyone advertisement wire image");
var fake = new FakePublication(WakePublishState.Started);
var publisher = new AirDropWakePublisher(() => fake);
using (var publishStop = new CancellationTokenSource())
using (var listenStop = new CancellationTokenSource())
{
    var outgoing = publisher.PublishAsync(duration, null, publishStop.Token);
    var passive = listener.ListenAsync(duration, listenStop.Token);
    Check(starts != 0 && fake.Starts == 1 && !passive.IsCompleted && !outgoing.IsCompleted, "concurrent scan/publish");
    Check((await publisher.PublishAsync(duration, null, CancellationToken.None)).State == WakePublishState.Busy, "publish busy");
    publishStop.Cancel();
    Check((await outgoing).State == WakePublishState.Cancelled && !passive.IsCompleted, "separate cancellation");
    listenStop.Cancel();
    Check((await passive).Status == WakeStatus.Cancelled && fake.Stops == 1 && fake.Disposals == 1, "duplex cleanup");
}
foreach (var state in new[] { WakePublishState.Started, WakePublishState.Waiting, WakePublishState.Unavailable })
{
    var port = new FakePublication(state);
    var outcome = await new AirDropWakePublisher(() => port).PublishAsync(TimeSpan.FromMilliseconds(30), null, CancellationToken.None);
    Check(outcome.State == (state == WakePublishState.Started ? WakePublishState.Finished : WakePublishState.Unavailable) &&
        port.Stops == 1 && port.Disposals == 1 && !port.HasHandlers, "release publisher after " + state);
}
var skipped = await new AirDropWakePublisher(() => throw new Exception("unexpected radio access"))
    .PublishAsync(duration, null, new CancellationToken(true));
Check(skipped.State == WakePublishState.Cancelled, "pre-cancelled broadcast");
Console.WriteLine("Bluetooth offline checks passed.");
return 0;

static bool Matches(ushort company, byte[] payload)
{
    var advertisement = new BluetoothLEAdvertisement();
    advertisement.ManufacturerData.Add(new BluetoothLEManufacturerData(company, payload.AsBuffer()));
    return WindowsWakeScan.ContainsWakeSignal(advertisement);
}

static void Check(bool actual, string name)
{
    if (!actual) throw new Exception($"Failed: {name}");
}

internal sealed class FakePublication(WakePublishState initial) : IWakePublication
{
    public event Action<WakePublishUpdate>? Changed;
    public int Starts, Stops, Disposals;
    public bool HasHandlers => Changed is not null;
    public void Start() { Starts++; Changed?.Invoke(new(initial, "fixture")); }
    public void Stop() { Stops++; Changed?.Invoke(new(WakePublishState.Finished, "")); }
    public void Dispose() => Disposals++;
}
