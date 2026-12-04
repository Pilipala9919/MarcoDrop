// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using MarcoDrop.Awdl;

namespace MarcoDrop.Discovery;

internal sealed record Ax101HostConnection(IAx101HostPort Port, int Index);
internal sealed class Ax101AdapterCreationException(int error)
    : Win32Exception(error, "Cannot create the dedicated AX101 adapter.") { }
internal sealed record Ax101HostState(Ax101Binding? Binding, int InterfaceIndex, string? Error, Ax101Traffic? Traffic = null)
{
    internal static readonly Ax101HostState Waiting = new(null, 0, null);
}

internal sealed class Ax101IpPump(IAx101IpDevice radio, Func<Ax101Traffic, Ax101HostConnection> open,
    Action<Ax101HostState> publish, Func<int, CancellationToken, Task>? retryDelay = null,
    Action<string>? diagLog = null)
{
    private readonly Func<int, CancellationToken, Task> waitToRetry = retryDelay ?? Task.Delay;
    private int loggedEvents;
    [SupportedOSPlatform("windows")]
    internal static Ax101HostConnection OpenHost(Ax101Traffic traffic)
    {
        var host = WintunHostPort.Open(traffic.LocalAddress);
        return new(host, host.InterfaceIndex);
    }

    internal async Task RunAsync(CancellationToken stop)
    {
        Ax101Binding? previous = null;
        int collisionRetries = 0;
        while (!stop.IsCancellationRequested)
        {
            int retryMs = 150;
            Ax101Binding? observed = null;
            try
            {
                var binding = radio.ReadBinding();
                observed = binding;
                if (previous == null || binding?.CanContinue(previous) != true) collisionRetries = 0;
                previous = binding;
                if (binding != null)
                {
                    var traffic = new Ax101Traffic(binding.Local, binding.Peer);
                    var host = open(traffic);
                    using (host.Port)
                    {
                        collisionRetries = 0;
                        stop.ThrowIfCancellationRequested();
                        // Adapter creation may take longer than the peer lifetime.
                        var confirmed = radio.ReadBinding();
                        if (confirmed != null && confirmed.CanContinue(binding))
                        {
                            publish(new(confirmed, host.Index, null, traffic));
                            try { await ExchangeAsync(confirmed, host, traffic, stop).ConfigureAwait(false); }
                            finally
                            {
                                if (stop.IsCancellationRequested || radio.ReadBinding() == null)
                                    publish(Ax101HostState.Waiting);
                            }
                        }
                    }
                }
                else publish(Ax101HostState.Waiting);
            }
            catch (Ax101BindingLostException)
            {
                if (stop.IsCancellationRequested || radio.ReadBinding() == null)
                    publish(Ax101HostState.Waiting);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
            catch (ObjectDisposedException) when (stop.IsCancellationRequested) { break; }
            // A previous Wintun adapter can still be disappearing after its owner closed it.
            // Each retry reads the live radio binding again and creates only our own adapter.
            catch (Ax101AdapterCreationException e) when (e.NativeErrorCode == 183 && collisionRetries < 8)
            {
                ++collisionRetries;
                retryMs = 250;
                publish(Ax101HostState.Waiting);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or Win32Exception or
                UnauthorizedAccessException or PlatformNotSupportedException or EntryPointNotFoundException or BadImageFormatException)
            {
                publish(new(null, 0, e switch
                {
                    FileNotFoundException => "缺少官方 Wintun 0.14.1 x64 组件。",
                    UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 or 1314 or 740 } =>
                        "Windows 拒绝创建或配置专用 IPv6 接口。此操作需要管理员权限。",
                    Win32Exception w => $"专用 IPv6 接口暂时不可用（Windows {w.NativeErrorCode}）。",
                    _ => e.Message
                }));
                retryMs = 5000;
            }
            var nextBinding = retryMs == 150 ? radio.ReadBinding() : null;
            if (nextBinding != null && nextBinding != observed)
            {
                await Task.Yield();
                continue;
            }
            await waitToRetry(retryMs, stop).ConfigureAwait(false);
        }
    }

    // Keep at most one packet per direction on backpressure. Bindings and both
    // held packets live only inside this exchange; a new token starts empty.
    private async Task ExchangeAsync(Ax101Binding binding, Ax101HostConnection connection, Ax101Traffic traffic, CancellationToken stop)
    {
        var host = connection.Port;
        void RefreshBinding()
        {
            var snapshot = radio.ReadBinding();
            if (snapshot == null || !snapshot.CanContinue(binding)) throw new Ax101BindingLostException();
            if (snapshot == binding) return;
            binding = snapshot;
            publish(new(binding, connection.Index, null, traffic));
        }
        bool Allowed(ReadOnlySpan<byte> datagram, bool fromPeer)
        {
            if (!traffic.Allows(datagram, fromPeer)) return false;
            if (binding.Stage == Ax101LinkStage.Proven || datagram[6] != 6 || traffic.SelectedId(datagram, fromPeer) != 0) return true;
            var tcp = datagram[40..];
            if ((tcp[12] >> 4) * 4 == tcp.Length && (tcp[13] & 0x3f) == (fromPeer ? 0x02 : 0x12)) return true;
            // A completing ACK may carry the first TLS bytes. The kernel can
            // promote before this worker's next poll; preserve that first packet.
            RefreshBinding();
            return binding.Stage == Ax101LinkStage.Proven;
        }
        void LogDiag(string message)
        {
            if (diagLog is null || Interlocked.Increment(ref loggedEvents) > 256) return;
            try { diagLog(message); } catch { }
        }
        byte[] input = new byte[Ax101IpDevice.Mtu];
        const int header = Ax101IpDevice.TokenHeaderBytes;
        byte[] outputBuffer = new byte[header + IAx101HostPort.MaxPacketBytes];
        int inputLength = 0, outputLength = 0;
        ulong inputSelection = 0, outputSelection = 0;
        long inputSince = 0, outputSince = 0, nextCheck = 0, lastActiveAt = 0;
        const long maxHoldMs = 3L * AwdlPeerClock.MaxElapsedMicroseconds / 1000;
        Func<byte[], bool> writeBrowseQuery = query => Allowed(query, fromPeer: false) && radio.WritePacket(binding.Token, query);
        bool PumpStep(long now)
        {
            bool progress = false;
            lock (traffic)
            {
                if (inputLength > 0 && traffic.SelectedId(input.AsSpan(0, inputLength), true) != inputSelection) inputLength = 0;
                if (outputLength != 0 && traffic.SelectedId(outputBuffer.AsSpan(header, outputLength), false) != outputSelection) outputLength = 0;
                if (inputLength == 0)
                {
                    inputLength = radio.ReadPacket(binding.Token, input);
                    if (inputLength != 0)
                    {
                        if (inputLength is < 40 or > Ax101IpDevice.Mtu)
                            throw new InvalidDataException("AX101 返回了无效长度的 IPv6 包。");
                        inputSince = now;
                        progress = true;
                        var inSpan = input.AsSpan(0, inputLength);
                        if (!Allowed(inSpan, fromPeer: true))
                        {
                            if (inSpan[6] == 6 && inputLength >= 60)
                            {
                                ushort sp = BinaryPrimitives.ReadUInt16BigEndian(inSpan[40..]);
                                ushort dp = BinaryPrimitives.ReadUInt16BigEndian(inSpan[42..]);
                                LogDiag($"Wintun 丢弃入站 TCP（{sp}->{dp}, flags=0x{inSpan[53]:X2}, {inputLength}B）");
                            }
                            inputLength = 0;
                        }
                        else
                        {
                            inputSelection = traffic.SelectedId(inSpan, true);
                            traffic.MdnsBrowser.ObserveAllowed(inSpan, now);
                            if (inSpan[6] == 6 && inputLength >= 60 && (inSpan[53] & 0x07) != 0)
                            {
                                ushort sp = BinaryPrimitives.ReadUInt16BigEndian(inSpan[40..]);
                                ushort dp = BinaryPrimitives.ReadUInt16BigEndian(inSpan[42..]);
                                bool csumOk = Ax101Traffic.VerifyTransportChecksum(inSpan);
                                LogDiag($"Wintun 注入入站 TCP（[{new IPAddress(inSpan[8..24])}]:{sp} -> :{dp}, flags=0x{inSpan[53]:X2}, {inputLength}B, csumOk={csumOk}）");
                            }
                        }
                    }
                }
                if (inputLength != 0 && host.WriteToWindows(input.AsMemory(0, inputLength)))
                {
                    inputLength = 0;
                    progress = true;
                }
                if (outputLength == 0)
                {
                    // Only refill after the driver has consumed (or invalidated) the held datagram.
                    outputLength = host.ReadFromWindows(outputBuffer, header);
                    if (outputLength != 0)
                    {
                        outputSince = now;
                        progress = true;
                        var output = outputBuffer.AsSpan(header, outputLength);
                        if (traffic.TryBuildLocalNeighborAdvertisement(output, out var localNa))
                        {
                            _ = host.WriteToWindows(localNa);
                            outputLength = traffic.UpgradeOutboundNeighborSolicitation(outputBuffer.AsSpan(header), outputLength);
                            output = outputBuffer.AsSpan(header, outputLength);
                            LogDiag($"Wintun 本地合成邻居可达应答 NA（{new IPAddress(localNa.AsSpan(8, 16))}, 出站 NS={output.Length}B）");
                        }
                        if (outputLength > Ax101IpDevice.Mtu || !Allowed(output, fromPeer: false))
                        {
                            if (outputLength >= 44 && (output[0] >> 4) == 6 &&
                                (output[6] == 6 || (output[6] == 58 && output[40] <= 4)))
                            {
                                string detail = output[6] == 6 && outputLength >= 60
                                    ? $"TCP {BinaryPrimitives.ReadUInt16BigEndian(output[40..])}" +
                                      $"->{BinaryPrimitives.ReadUInt16BigEndian(output[42..])} flags=0x{output[53]:X2}"
                                    : $"ICMPv6 type={output[40]} code={output[41]}";
                                LogDiag($"Wintun 过滤出站包（{detail}, {outputLength}B）");
                            }
                            outputLength = 0;
                        }
                        else
                        {
                            outputSelection = traffic.SelectedId(output, false);
                            if (output[6] == 6 && outputLength >= 60 && (output[53] & 0x07) != 0)
                            {
                                ushort sp = BinaryPrimitives.ReadUInt16BigEndian(output[40..]);
                                ushort dp = BinaryPrimitives.ReadUInt16BigEndian(output[42..]);
                                LogDiag($"Wintun 发出出站 TCP（:{sp} -> [{new IPAddress(output.Slice(24, 16))}]:{dp}, flags=0x{output[53]:X2}, {outputLength}B）");
                            }
                        }
                    }
                }
                if (outputLength != 0 && radio.WriteBufferedPacket(binding.Token, outputBuffer, outputLength))
                {
                    outputLength = 0;
                    progress = true;
                }
                if (outputLength == 0 && traffic.MdnsBrowser.TryWriteQuery(now, writeBrowseQuery)) progress = true;
            }
            return progress;
        }
        nint hiResTimer = OperatingSystem.IsWindows()
            ? CreateWaitableTimerExW(0, 0, 0x00000002u, 0x001F0003u) // CREATE_WAITABLE_TIMER_HIGH_RESOLUTION | TIMER_ALL_ACCESS
            : 0;
        try
        {
            while (true)
            {
                stop.ThrowIfCancellationRequested();
                long now = Environment.TickCount64;
                if (now >= nextCheck)
                {
                    RefreshBinding();
                    nextCheck = now + 100;
                }
                if (inputLength > 0 && now - inputSince >= maxHoldMs) inputLength = 0;
                if (outputLength != 0 && now - outputSince >= maxHoldMs) outputLength = 0;

                bool any = false, more = false;
                for (int i = 0; i < 256; i++)
                {
                    stop.ThrowIfCancellationRequested();
                    if (!PumpStep(now)) break;
                    any = true;
                    more = i == 255;
                }
                if (any) lastActiveAt = now;
                // Device reads are nonblocking. Keep active bursts sub-millisecond
                // (0.5 ms high-resolution waitable timer) instead of sleeping a full
                // 15.6 ms OS timer quantum on Task.Delay(4); yield to Task.Delay when idle.
                if (more)
                {
                    await Task.Yield();
                }
                else if (hiResTimer != 0 && now - lastActiveAt < 500)
                {
                    long due100ns = -5000L; // 0.5 ms relative wait
                    if (SetWaitableTimer(hiResTimer, in due100ns, 0, 0, 0, false))
                        _ = WaitForSingleObject(hiResTimer, 2u);
                    else
                        await Task.Delay(1, stop).ConfigureAwait(false);
                }
                else
                {
                    await Task.Delay(4, stop).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            traffic.MdnsBrowser.EndBinding();
            if (hiResTimer != 0) _ = CloseHandle(hiResTimer);
        }
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern nint CreateWaitableTimerExW(nint security, nint name, uint flags, uint desiredAccess);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWaitableTimer(nint timer, in long dueTime, int period, nint completion, nint arg, [MarshalAs(UnmanagedType.Bool)] bool resume);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint WaitForSingleObject(nint handle, uint milliseconds);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint handle);
}
