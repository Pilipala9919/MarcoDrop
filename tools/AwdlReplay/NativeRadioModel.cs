using System.Runtime.InteropServices;
using MarcoDrop.Awdl;

/// <summary>Optional test adapter for the user-mode AX101 command codec. All completions are simulated.</summary>
internal sealed class NativeRadioModel : IDisposable
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr Open(ulong local, ulong peer);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void Close(IntPtr station);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int TuneStation(IntPtr station, byte channel, byte operatingClass);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Transmit(IntPtr station, [In] byte[] frame, int length, byte channel, byte operatingClass, long now, long deadline);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Receive(IntPtr sender, IntPtr receiver, [In] byte[] datagram, int length, byte channel, byte operatingClass, long now);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Discovery(ulong sender, ulong receiver, [In] byte[] mpdu, int length, byte channel, byte operatingClass, long now, long deadline);

    private readonly Open open;
    private readonly Close close;
    private readonly TuneStation tune;
    private readonly Transmit tx;
    private readonly Receive receive;
    private readonly Discovery discovery;
    private IntPtr library;
    private readonly List<IntPtr> stations = new(2);
    private long tunes, unsupportedTunes, unsupportedFrames, multicast, verifiedFrames;
    public long Deliveries { get; private set; }

    public NativeRadioModel(string path)
    {
        library = NativeLibrary.Load(Path.GetFullPath(path));
        try
        {
            open = Export<Open>("MarcoProbeOpen");
            close = Export<Close>("MarcoProbeClose");
            tune = Export<TuneStation>("MarcoProbeTune");
            tx = Export<Transmit>("MarcoProbeTx");
            receive = Export<Receive>("MarcoProbeReceive");
            discovery = Export<Discovery>("MarcoProbeDiscovery");
        }
        catch { NativeLibrary.Free(library); throw; }
    }

    private T Export<T>(string name) where T : Delegate =>
        Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, name));

    public IntPtr AddStation(ulong local, ulong peer)
    {
        IntPtr handle = open(local, peer);
        if (handle == IntPtr.Zero) throw new InvalidDataException("AX101 model rejected the station pair.");
        stations.Add(handle);
        return handle;
    }

    public void VerifyDiscovery(ulong sender, ulong receiver, AwdlAnnouncement announcement, long now)
    {
        VerifyGroupFrame(sender, receiver, announcement.Frame, announcement.Channel, now, announcement.ValidUntilUs);
    }

    public void VerifyMulticast(ulong sender, ulong receiver, AwdlLinkTransmission packet, long now)
    {
        VerifyGroupFrame(sender, receiver, packet.Frame, packet.Channel, now, packet.ValidUntilUs);
    }

    private void VerifyGroupFrame(ulong sender, ulong receiver, ReadOnlyMemory<byte> frame,
        AwdlChannel channel, long now, long deadline)
    {
        byte[] mpdu = frame.ToArray();
        if (discovery(sender, receiver, mpdu, mpdu.Length, channel.Number,
            channel.OperatingClass ?? 0, now, deadline) != 1)
            throw new InvalidDataException("The native model rejected an AWDL discovery or multicast frame.");
    }

    public bool Tune(IntPtr handle, AwdlChannel channel)
    {
        int result = tune(handle, channel.Number, channel.OperatingClass ?? 0);
        if (result == 0) { unsupportedTunes++; return false; }
        if (result != 1) throw new InvalidDataException("AX101 model rejected a PHY command or completion.");
        tunes++;
        return true;
    }

    public bool Verify(IntPtr handle, bool tuned, AwdlLinkTransmission packet, long now)
    {
        if (!tuned) { unsupportedFrames++; return false; }
        byte[] frame = packet.Frame.ToArray();
        int result = tx(handle, frame, frame.Length, packet.Channel.Number, packet.Channel.OperatingClass ?? 0, now, packet.ValidUntilUs);
        if (result == 0 && (frame[4] & 1) != 0) { multicast++; return false; }
        if (result != 1) throw new InvalidDataException("The native AWDL TX model rejected the queued frame or its encoded bytes.");
        verifiedFrames++;
        return true;
    }

    public void VerifyDelivery(IntPtr sender, IntPtr receiver, AwdlChannel channel, ReadOnlySpan<byte> datagram, long now)
    {
        if (receive(sender, receiver, datagram.ToArray(), datagram.Length, channel.Number, channel.OperatingClass ?? 0, now) != 1)
            throw new InvalidDataException("The native RX model did not recover the peer's IPv6 datagram.");
        Deliveries++;
    }

    public void Report(long captureTx, long captureRx) => Console.WriteLine($"Offline AX101 model: {tunes} supported PHY confirmations; {unsupportedTunes} unsupported tunes; " +
        $"{verifiedFrames} unicast TX commands byte-checked ({captureTx} from input datagrams, {verifiedFrames - captureTx} generated link probes); " +
        $"{Deliveries} matching-radio datagrams decoded by native RX ({captureRx} from input datagrams, {Deliveries - captureRx} generated link probes); " +
        $"{unsupportedFrames} TX outside modeled channel/width; " +
        $"{multicast} multicast TX outside modeled station.");

    public void Dispose()
    {
        if (library == IntPtr.Zero) return;
        foreach (IntPtr station in stations) close(station);
        NativeLibrary.Free(library);
        library = IntPtr.Zero;
    }
}
