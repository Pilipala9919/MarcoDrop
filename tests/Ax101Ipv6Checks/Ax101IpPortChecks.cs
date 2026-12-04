// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using MarcoDrop.Awdl;
using MarcoDrop.Discovery;

internal static class Ax101IpPortChecks
{
    private const ulong Local = 0x020000000003, Peer = 0x0a3456789abc;
    private sealed class PortModel : IAx101DiscoveryLease
    {
        internal volatile Ax101Binding? Binding;
        internal Ax101Binding? PromoteOnNextRx;
        internal readonly ConcurrentQueue<byte[]> Receive = [];
        internal readonly ConcurrentQueue<(ulong Token, byte[] Packet)> Transmitted = [];
        internal int Busy, BusyObserved, Queries, Closed;
        internal ulong Selection, LastSelection;
        public IAx101IpDevice IpDevice { get; }

        internal PortModel() => IpDevice = new Ax101IpDevice(Control);
        public bool Renew() => Volatile.Read(ref Closed) == 0;
        public void Dispose() => Interlocked.Increment(ref Closed);
        private int Control(uint code, byte[]? input, int inputCount, byte[]? output, int capacity, out int returned)
        {
            returned = 0;
            if (Volatile.Read(ref Closed) != 0) return 6;
            var binding = Binding;
            if (code == 0x0022a02c)
            {
                Check(input is null && inputCount == 0 && output?.Length == 32 && capacity == 32, "binding request ABI");
                Interlocked.Increment(ref Queries);
                if (binding == null) return 0;
                byte[] encoded = Describe(binding);
                encoded.CopyTo(output!, 0);
                returned = encoded.Length;
                return 0;
            }
            Check(input != null && inputCount >= 12 &&
                input.AsSpan(0, 4).SequenceEqual(new byte[] { 1, 0, 0, 0 }), "I/O protocol version");
            if (binding == null || BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(4)) != binding.Token) return 21;
            if (code == Ax101IpDevice.OpenOutbound)
            {
                Check(inputCount == 16 && capacity == 8 && output != null &&
                    BinaryPrimitives.ReadUInt16LittleEndian(input.AsSpan(12)) == 49155 &&
                    BinaryPrimitives.ReadUInt16LittleEndian(input.AsSpan(14)) == 39241, "open outbound ABI");
                if (Selection != 0) return 170;
                Selection = ++LastSelection;
                BinaryPrimitives.WriteUInt64LittleEndian(output, Selection);
                returned = 8;
                return 0;
            }
            if (code == Ax101IpDevice.CloseOutbound)
            {
                Check(inputCount == 20 && capacity == 0 && output == null && Selection != 0 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(12)) == Selection, "close outbound ABI");
                Selection=0;
                return 0;
            }
            if (code == 0x0022a030)
            {
                Check(inputCount == 12 && output?.Length == 1500 && capacity == 1500, "input ABI");
                if (!Receive.TryDequeue(out var packet)) return 0;
                if (Interlocked.Exchange(ref PromoteOnNextRx, null) is { } next) Binding = next;
                packet.CopyTo(output!, 0);
                returned = packet.Length;
                return 0;
            }
            Check( code == 0x0022a034 && output == null && capacity == 0 && inputCount is >= 52 and <= 1512, "output ABI");
            if (Volatile.Read(ref Busy) != 0)
            {
                int observed = Interlocked.Increment(ref BusyObserved);
                return (observed % 3) switch { 1 => 170, 2 => 549, _ => 1237 };
            }
            Transmitted.Enqueue((binding.Token, input!.AsSpan(12, inputCount - 12).ToArray()));
            return 0;
        }
    }

    private sealed class Tun : IAx101HostPort
    {
        internal readonly ConcurrentQueue<byte[]> FromWindows = [], ToWindows = [];
        internal int Busy, Closed, Tries;
        public int ReadFromWindows(byte[] storage, int offset)
        {
            if (!FromWindows.TryDequeue(out var p)) return 0;
            p.CopyTo(storage, offset);
            return p.Length;
        }
        public bool WriteToWindows(ReadOnlyMemory<byte> packet)
        {
            Interlocked.Increment(ref Tries);
            if (Volatile.Read(ref Busy) != 0) return false;
            ToWindows.Enqueue(packet.ToArray());
            return true;
        }
        public void Dispose() => Interlocked.Increment(ref Closed);
    }

    internal static async Task Run()
    {
        CheckWintunBufferReuse();
        await CheckAdapterRetries();
        await CheckInboundDiscoverCandidates();
        var first = new Ax101Binding(0xffedcba987654321UL, Local, Peer);
        var second = first with { Token = first.Token + 1, Peer = Peer + 2 };
        byte[] wire = Describe(first);
        Check(Ax101IpDevice.DecodeBinding(wire) == first && Ax101IpDevice.DecodeBinding([]) == null, "wire MAC order/token");
        for (int i = 1; i < 32; i++) Reject(wire.AsSpan(0, i).ToArray());
        Reject(new byte[33]);
        foreach (int index in new[] { 0, 4, 16, 22, 28, 31 })
        {
            byte[] bad = wire.ToArray();
            bad[index] ^= 1;
            Reject(bad);
        }
        var noToken = wire.ToArray(); Array.Clear(noToken, 8, 8); Reject(noToken);
        var self = wire.ToArray(); Array.Copy(self, 16, self, 22, 6); Reject(self);
        var nullLocal = wire.ToArray(); Array.Clear(nullLocal, 16, 6); Reject(nullLocal);
        var nullPeer = wire.ToArray(); Array.Clear(nullPeer, 22, 6); Reject(nullPeer);
        var kernel = new PortModel();
        // An adapter with the normal identity cannot pass the UI check before the driver grants this particular peer/lease.
        var localInterface = new AwdlInterface(AwdlInterfaces.Ax101Id.ToString(), AwdlInterfaces.Ax101Name, 19,
            new IPAddress(AwdlLink.LinkLocal(Local), 19));
        var ports = new ConcurrentQueue<Tun>();
        using var control = new Ax101DiscoveryControl(() => kernel, () => Environment.TickCount64, _ =>
        {
            var h = new Tun(); ports.Enqueue(h); return new Ax101HostConnection(h, 19);
        });
        control.SetRequested(true);
        await Until(() => Volatile.Read(ref kernel.Queries) > 0);
        Check(ports.IsEmpty && control.BindingFor(localInterface) == 0, "no interface from lease alone");
        kernel.Binding = first with { Stage = Ax101LinkStage.Bootstrap };
        await Until(() => control.BindingFor(localInterface) == first.Token);
        Check(control.BindingFor(localInterface with { Index = 14 }) == 0 &&
            control.BindingFor(localInterface with { Address = IPAddress.IPv6Loopback }) == 0, "require current interface/address");
        var host = ports.Single();
        var address = new IPAddress(AwdlLink.LinkLocal(first.Peer), localInterface.Index);
        Check(address.Equals(control.PeerAddressFor(localInterface,first.Token)) &&
            control.PeerAddressFor(localInterface, first.Token + 1) == null, "scoped current peer address");
        var endpoint = new IPEndPoint(address,39241);
        try
        {
            using var rejected = control.OpenOutbound(localInterface, first.Token, new IPEndPoint(IPAddress.IPv6Loopback,39241),49155);
            throw new InvalidDataException("Accepted a mismatched selected service address.");
        }
        catch (Ax101BindingLostException) { }
        byte[] senderSyn = Handshake(first,false), selectedReply = Handshake(first,true);
        BinaryPrimitives.WriteUInt16BigEndian(senderSyn.AsSpan(40),49155);
        BinaryPrimitives.WriteUInt16BigEndian(senderSyn.AsSpan(42),39241);
        BinaryPrimitives.WriteUInt16BigEndian(selectedReply.AsSpan(40),39241);
        BinaryPrimitives.WriteUInt16BigEndian(selectedReply.AsSpan(42),49155);
        senderSyn[53]=2; selectedReply[53]=0x12;
        using (var session = control.OpenOutbound(localInterface,first.Token,endpoint,49155))
        {
            host.FromWindows.Enqueue(senderSyn);
            kernel.Receive.Enqueue(selectedReply);
            await Until(() => kernel.Transmitted.Count==1 && host.ToWindows.Count==1);
            Check(kernel.Transmitted.TryDequeue(out var sent) && sent.Packet.SequenceEqual(senderSyn) &&
                host.ToWindows.TryDequeue(out var received) && received.SequenceEqual(selectedReply), "selected TCP through pump");
            Volatile.Write(ref kernel.Busy,1);
            int busyBefore=kernel.BusyObserved;
            host.FromWindows.Enqueue(senderSyn);
            await Until(() => kernel.BusyObserved>busyBefore);
        }
        Check(kernel.Selection==0, "scope revoked");
        using (var replacement = control.OpenOutbound(localInterface,first.Token,endpoint,49155))
        {
            Volatile.Write(ref kernel.Busy,0);
            host.FromWindows.Enqueue(senderSyn);
            await Until(() => kernel.Transmitted.Count!=0);
            Check(kernel.Transmitted.TryDequeue(out _) && kernel.Transmitted.IsEmpty, "old queued socket discarded at reopen");
        }
        Check(!control.HasPeerProof(first.Token), "bootstrap is not a TCP proof");
        var syn = Handshake(first, true);
        var synAck = Handshake(first, false);
        var badFlags = syn.ToArray(); badFlags[53] |= 1;
        var wrongSyn = synAck.ToArray(); wrongSyn[53] = 2;
        kernel.Receive.Enqueue(Tcp(first.Peer, first.Local, true, 0x0a));
        kernel.Receive.Enqueue(badFlags);
        kernel.Receive.Enqueue(syn);
        host.FromWindows.Enqueue(Tcp(first.Local, first.Peer, false, 0x0d));
        host.FromWindows.Enqueue(wrongSyn);
        host.FromWindows.Enqueue(synAck);
        await Until(() => host.ToWindows.Count == 1 && kernel.Transmitted.Count == 1);
        Check(host.ToWindows.TryDequeue(out var selectedSyn) && selectedSyn.SequenceEqual(syn) &&
            kernel.Transmitted.TryDequeue(out var selectedSynAck) && selectedSynAck.Packet.SequenceEqual(synAck),
            "bootstrap only permits the scoped zero-data SYN/SYN-ACK, including ECN");
        // Actual data becomes readable in the same RX callback that proves the peer,
        // after the worker has already sampled the earlier bootstrap descriptor.
        var firstTls = Tcp(first.Peer, first.Local, true, 0xab); firstTls[53] = 0x18;
        Volatile.Write(ref kernel.PromoteOnNextRx, first);
        kernel.Receive.Enqueue(firstTls);
        await Until(() => control.HasPeerProof(first.Token) && !host.ToWindows.IsEmpty);
        Check(host.ToWindows.TryDequeue(out var handedUp) && handedUp.SequenceEqual(firstTls) &&
            ports.Count == 1 && host.Closed == 0 && control.BindingFor(localInterface) == first.Token,
            "promotion preserves first data, listener token and Wintun instance");
        Volatile.Write(ref kernel.Busy, 1);
        Volatile.Write(ref host.Busy, 1);
        byte[][] inbound = Enumerable.Range(0, 70).Select(i => Tcp(first.Peer, first.Local, true, i)).ToArray();
        byte[][] outbound = Enumerable.Range(130, 70).Select(i => Tcp(first.Local, first.Peer, false, i)).ToArray();
        var wrong = inbound[0].ToArray(); wrong[42] = 0; wrong[43] = 22;
        var alien = outbound[0].ToArray(); alien[8] = 0x20;
        kernel.Receive.Enqueue(wrong);
        host.FromWindows.Enqueue(alien);
        foreach (var p in inbound) kernel.Receive.Enqueue(p);
        foreach (var p in outbound) host.FromWindows.Enqueue(p);
        await Until(() => Volatile.Read(ref kernel.BusyObserved) > 0 && Volatile.Read(ref host.Tries) > 0);
        Check(host.ToWindows.IsEmpty && kernel.Transmitted.IsEmpty, "retry preserves first packets");
        Volatile.Write(ref kernel.Busy, 0);
        Volatile.Write(ref host.Busy, 0);
        await Until(() => host.ToWindows.Count == inbound.Length && kernel.Transmitted.Count == outbound.Length);
        Check(host.ToWindows.Select((p, i) => p.SequenceEqual(inbound[i])).All(v => v) &&
            kernel.Transmitted.Select((p, i) => p.Token == first.Token && p.Packet.SequenceEqual(outbound[i])).All(v => v),
            "ordered MTU traffic, filtered alien traffic, backpressure and batch rollover");

        int oldBusy = kernel.BusyObserved;
        Volatile.Write(ref kernel.Busy, 1);
        host.FromWindows.Enqueue(outbound[0]);
        await Until(() => Volatile.Read(ref kernel.BusyObserved) > oldBusy);
        kernel.Binding = second;
        await Until(() => control.BindingFor(localInterface) == second.Token);
        Volatile.Write(ref kernel.Busy, 0);
        var other = ports.Last();
        other.FromWindows.Enqueue(Tcp(second.Local, second.Peer, false, 7));
        await Until(() => kernel.Transmitted.Count == outbound.Length + 1);
        Check(kernel.Transmitted.Last().Token == second.Token && host.Closed == 1 &&
            kernel.Transmitted.Last().Packet[^1] == 7, "staged packet isolated across peer changes");
        kernel.Binding = null;
        await Until(() => Volatile.Read(ref other.Closed) == 1);
        Check(control.BindingFor(localInterface) == 0 && control.LinkError == null, "lost binding tears down the adapter");
        control.SetRequested(false); await control.Shutdown.WaitAsync(TimeSpan.FromSeconds(3));
        Check(kernel.Closed == 1, "owner file closed");

        // The driver can withdraw readiness during slow Windows adapter creation.
        var lost = new PortModel { Binding = first };
        var transient = new Tun();
        using var blocked = new ManualResetEventSlim();
        using var entering = new ManualResetEventSlim();
        using var waiting = new Ax101DiscoveryControl(() => lost, () => Environment.TickCount64, _ =>
        {
            entering.Set(); if (!blocked.Wait(TimeSpan.FromSeconds(3))) throw new TimeoutException();
            return new(transient, 19);
        });
        int published = 0;
        waiting.LinkChanged += (_, _) => { if (waiting.BindingFor(localInterface) != 0) Interlocked.Increment(ref published); };
        waiting.SetRequested(true);
        await Until(() => entering.IsSet);
        lost.Binding = null;
        blocked.Set();
        await Until(() => Volatile.Read(ref transient.Closed) == 1);
        Check(published == 0, "stale adapter never starts listener");
        waiting.SetRequested(false); await waiting.Shutdown.WaitAsync(TimeSpan.FromSeconds(3));
        Console.WriteLine("AX101 typed IPv6 port: ABI, lease, peer rollover, two-way 1500-byte bursts, filtering, backpressure and cancellation passed (model I/O).");
    }

    private static void CheckWintunBufferReuse()
    {
        const int header = Ax101IpDevice.TokenHeaderBytes, maximum = 1450, iterations = 8192;
        var source = new byte[maximum];
        for (int i = 0; i < source.Length; ++i) source[i] = (byte)(i * 17);
        var storage = new byte[header + maximum + 1];
        Array.Fill(storage, (byte)0xcc);
        var ring = Marshal.AllocHGlobal(maximum);
        try
        {
            Marshal.Copy(source, 0, ring, maximum);
            bool expectShared = true, busy = true;
            int packetLength = maximum;
            var device = new Ax101IpDevice((uint code, byte[]? input, int bytes, byte[]? output, int capacity, out int returned) =>
            {
                returned = 0;
                if (code != Ax101IpDevice.EnqueueIpv6 || input == null || bytes != header + packetLength ||
                    (expectShared && !ReferenceEquals(input, storage)) || BinaryPrimitives.ReadUInt32LittleEndian(input) != 1 ||
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(4)) != 42 ||
                    !source.AsSpan(0,packetLength).SequenceEqual(input.AsSpan(header,packetLength)))
                    throw new InvalidDataException("Buffered IOCTL changed the packet, range, identity or lease.");
                return busy ? 170 : 0;
            });
            int length = WintunHostPort.CopyRingPacket(ring, maximum, storage, header);
            Check(length == maximum && storage[header-1] == 0xcc && storage[^1] == 0xcc, "ring copy respects reserved header and tail");
            Check(!device.WriteBufferedPacket(42, storage, length), "busy does not consume staged packet");
            busy = false;
            Check(device.WriteBufferedPacket(42, storage, length), "busy retry uses original payload and storage");
            Check(WintunHostPort.CopyRingPacket(ring, maximum, storage, header + 2) == 0 &&
                  WintunHostPort.CopyRingPacket(ring, 39, storage, header) == 0, "short/oversized copy rejected before reading");

            long Measure(bool reuse, int count)
            {
                expectShared = reuse;
                long start = GC.GetAllocatedBytesForCurrentThread();
                for (int i = 0; i < count; ++i)
                {
                    packetLength = (i & 1) == 0 ? maximum : 64;
                    if (reuse)
                    {
                        int size = WintunHostPort.CopyRingPacket(ring, (uint)packetLength, storage, header);
                        device.WriteBufferedPacket(42, storage, size);
                    }
                    else
                    {
                        var oldPacket = new byte[packetLength];
                        Marshal.Copy(ring, oldPacket, 0, packetLength);
                        device.WritePacket(42, oldPacket);
                    }
                }
                return GC.GetAllocatedBytesForCurrentThread() - start;
            }
            Measure(false, 16);
            Measure(true, 16);
            long original = Measure(false, iterations), reused = Measure(true, iterations);
            Check(original >= (long)(iterations / 2) * (64 + maximum) && reused == 0, "no per-packet arrays in the Wintun-to-IOCTL path");
            Console.WriteLine($"Wintun buffer check: {iterations} alternating {maximum}/64-byte packets, managed allocations {original} -> {reused} bytes.");
        }
        finally { Marshal.FreeHGlobal(ring); }
    }

    private static async Task CheckInboundDiscoverCandidates()
    {
        var multi = new Ax101Binding(31, Local, Ax101Traffic.MultiPeerSentinelMac);
        var kernel = new PortModel { Binding = multi };
        var adapter = new AwdlInterface(AwdlInterfaces.Ax101Id.ToString(), AwdlInterfaces.Ax101Name, 19,
            new IPAddress(AwdlLink.LinkLocal(Local), 19));
        var peer = new IPAddress(AwdlLink.LinkLocal(Peer), adapter.Index);
        var port = new IPEndPoint(peer, AwdlInterfaces.Ax101DirectDiscoverPort);
        long clock = 1000;
        Ax101Traffic? current = null;
        using var control = new Ax101DiscoveryControl(() => kernel, () => clock, traffic =>
        {
            current = traffic;
            return new(new Tun(), adapter.Index);
        });
        control.SetRequested(true);
        await Until(() => control.BindingFor(adapter) == multi.Token);
        var traffic = current!;
        var replied = control.CaptureRemoteDiscover(adapter, peer) ?? throw new Exception("remote callback was not captured");
        var senderEvents = new List<string>();
        var receiverEvents = new List<string>();
        control.DiagnosticLog = receiverEvents.Add;
        using var search = control.StartReceiverBrowse(adapter, multi.Token, diagnosticLog: senderEvents.Add);
        Check(search.Snapshot().Count == 0, "live browse starts with no candidates");
        _ = search.Snapshot();
        Check(senderEvents.Count(s => s.Contains("发件发现候选")) == 1 && receiverEvents.Count == 0,
            "unchanged counts only log once, routed to explicit sender diagnostics");
        Check(control.MergeDiscoveries(adapter, multi.Token, traffic, []).Count == 0, "TCP alone cannot nominate a peer");
        Check(control.CaptureRemoteDiscover(adapter, IPAddress.IPv6Loopback) == null &&
            control.CaptureRemoteDiscover(adapter, adapter.Address) == null &&
            control.CaptureRemoteDiscover(adapter, new IPAddress(peer.GetAddressBytes(), 21)) == null &&
            control.CaptureRemoteDiscover(adapter, new IPAddress(AwdlLink.LinkLocal(Ax101Traffic.MultiPeerSentinelMac), 19)) == null,
            "exclude loopback, local, foreign scope, and multi-peer sentinel");
        replied();
        Check(search.Snapshot().Single().Endpoint.Equals(port), "new inbound Discover is visible without restarting the same browse");
        _ = search.Snapshot();
        Check(senderEvents.Count(s => s.Contains("发件发现候选")) == 2 && senderEvents[^1].Contains("补充 1"),
            "reply arriving on the same listening socket changes candidate counts exactly once");
        Check(control.MergeDiscoveries(adapter, multi.Token, traffic, []).Single().Endpoint.Equals(port),
            "after incoming Discover, the exact scoped address and direct port become a candidate");
        var advertised = new AirDropPeer("phone", port, true);
        var other = new AirDropPeer("other port", new(peer, 49235), false);
        Check(control.MergeDiscoveries(adapter, multi.Token, traffic, [other, other]).Select(p => p.Endpoint)
            .SequenceEqual(new[] { other.Endpoint, port }), "Bonjour comes first and a different port preserves the fallback");
        Check(control.MergeDiscoveries(adapter, multi.Token, traffic, [advertised]).Single() == advertised,
            "an advertised endpoint keeps its source and capabilities");
        clock += Ax101DiscoveryControl.InboundDiscoverLifetimeMs;
        Check(control.MergeDiscoveries(adapter, multi.Token, traffic, []).Count == 0, "stale receipt expires");
        replied();
        var next = multi with { Token = multi.Token + 1, Peer = Peer + 2 };
        kernel.Binding = next;
        await Until(() => control.BindingFor(adapter) == next.Token);
        try { search.Snapshot(); throw new InvalidDataException("Old browse snapshot reused replacement binding"); }
        catch (Ax101BindingLostException) { }
        Check(!traffic.MdnsBrowser.TryWriteQuery(Environment.TickCount64 + 30000, _ => true), "replaced binding stops all old browse writes");
        replied();
        Check(control.MergeDiscoveries(adapter, next.Token, current!, []).Count == 0 &&
            control.CaptureRemoteDiscover(adapter, peer) == null, "rollover clears old candidates and late completions");
        control.SetRequested(false);
        await control.Shutdown.WaitAsync(TimeSpan.FromSeconds(3));
        Check(control.CaptureRemoteDiscover(adapter, peer) == null, "a released binding admits no candidates");
    }

    private static async Task CheckAdapterRetries()
    {
        var first = new Ax101Binding(21, Local, Peer, Ax101LinkStage.Bootstrap);
        var second = new Ax101Binding(22, Local + 2, Peer + 2);
        using var cancel = new CancellationTokenSource();
        var radio = new PortModel { Binding = first };
        var host = new Tun();
        List<int> delays = [];
        List<Ax101HostState> states = [];
        int attempts = 0;
        var pump = new Ax101IpPump(radio.IpDevice, traffic =>
        {
            ++attempts;
            var active = attempts <= 10 ? first : second;
            Check(traffic.LocalAddress.SequenceEqual(AwdlLink.LinkLocal(active.Local)), "fresh adapter identity after binding changes");
            if (attempts < 12) throw new Ax101AdapterCreationException(183);
            return new(host, 14);
        }, state =>
        {
            states.Add(state);
            if (state.Binding != null) cancel.Cancel();
        }, (ms, token) =>
        {
            token.ThrowIfCancellationRequested();
            delays.Add(ms);
            if (attempts == 1) radio.Binding = first with { Stage = Ax101LinkStage.Proven };
            if (attempts == 10) radio.Binding = second;
            return Task.CompletedTask;
        });
        try { await pump.RunAsync(cancel.Token); }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        int[] expected = [250, 250, 250, 250, 250, 250, 250, 250, 5000, 5000, 250];
        Check(delays.SequenceEqual(expected) && attempts == 12 && host.Closed == 1, "bounded creation retries per live binding");
        Check(states.Where(s => s.Binding != null).Single().Binding == second &&
            states.Count(s => s.Error != null) == 2, "publish only confirmed binding and surface persistent name collisions");

        foreach (var failure in new System.ComponentModel.Win32Exception[]
            { new(183), new Ax101AdapterCreationException(5), new Ax101AdapterCreationException(183) })
        {
            using var stop = new CancellationTokenSource();
            var waiting = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            int opens = 0;
            var check = new Ax101IpPump(radio.IpDevice, _ => { ++opens; throw failure; }, _ => { }, (ms, token) =>
            {
                waiting.SetResult(ms);
                return Task.Delay(Timeout.Infinite, token);
            });
            var running = check.RunAsync(stop.Token);
            int scheduled = await waiting.Task.WaitAsync(TimeSpan.FromSeconds(2));
            stop.Cancel();
            try { await running.WaitAsync(TimeSpan.FromSeconds(2)); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            bool collision = failure is Ax101AdapterCreationException { NativeErrorCode: 183 };
            Check(scheduled == (collision ? 250 : 5000) && opens == 1, "cancel adapter retry and distinguish creation from later Win32 errors");
        }

        {
            var rotRadio = new PortModel { Binding = first };
            using var rotStop = new CancellationTokenSource();
            var rotSecond = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            List<Ax101HostState> rotStates = [];
            int rotDelays = 0, rotOpens = 0;
            var rotPump = new Ax101IpPump(rotRadio.IpDevice, traffic =>
            {
                ++rotOpens;
                var active = rotOpens == 1 ? first : second;
                Check(traffic.Allows(Tcp(active.Peer, active.Local, true, 1), true), "allows 8773");
                var port8770 = Tcp(active.Peer, active.Local, true, 1);
                port8770[42] = 0x22; port8770[43] = 0x42;
                Check(traffic.Allows(port8770, true), "allows 8770");
                if (rotOpens == 1) rotRadio.Binding = second;
                return new(new Tun(), rotOpens == 1 ? 14 : 15);
            }, state =>
            {
                rotStates.Add(state);
                if (state.Binding == second) rotSecond.TrySetResult();
            }, (_, token) => { token.ThrowIfCancellationRequested(); ++rotDelays; return Task.CompletedTask; });
            var rotRun = rotPump.RunAsync(rotStop.Token);
            await rotSecond.Task.WaitAsync(TimeSpan.FromSeconds(2));
            bool hadWaitingBeforeStop = rotStates.Any(s => s.Binding == null && s.Error == null);
            int delaysBeforeStop = rotDelays;
            rotStop.Cancel();
            try { await rotRun.WaitAsync(TimeSpan.FromSeconds(2)); }
            catch (OperationCanceledException) when (rotStop.IsCancellationRequested) { }
            Check(delaysBeforeStop == 0 && !hadWaitingBeforeStop && rotStates[^1] == Ax101HostState.Waiting,
                "peer rotation skips Waiting and retry delay while next binding is present");
        }
    }

    internal static async Task Native(string path)
    {
        var local = new byte[] { 2, 0, 0, 0, 0, 3 };
        var peer = new byte[] { 0x0a,0x34,0x56,0x78,0x9a,0xbc };
        using var c = new NativePeerPort(path, local, peer);
        var device = new Ax101IpDevice(c.Call);
        var binding = device.ReadBinding();
        Check(binding is { Token: > 0, Local: Local, Peer: Peer }, "native binding");
        var sampleRx = Tcp(Peer, Local, true, 20);
        var sampleTx = Tcp(Local, Peer, false, 19);
        byte[] temp = new byte[1500];
        var wrongRx = sampleRx.ToArray(); wrongRx[42] = 0; wrongRx[43] = 22;
        Check(c.Radio(true, wrongRx, wrongRx.Length) == 0, "C receive scope");
        try { device.ReadPacket(binding!.Token + 1, temp); throw new Exception("C accepted stale token"); }
        catch (Ax101BindingLostException) { }
        try { device.WritePacket(binding!.Token, sampleRx); throw new Exception("C accepted reverse source"); }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 87) { }

        Check(c.Stage(0) && c.Stage(2), "bootstrap for sender");
        var senderBinding = device.ReadBinding()!;
        var query = DiscoveryDatagram(false);
        var answer = DiscoveryDatagram(true);
        Check(c.Radio(true,answer,answer.Length)==0, "reject unsolicited legacy mDNS answer");
        Check(device.WritePacket(senderBinding.Token,query) && c.Radio(false,temp,temp.Length)==query.Length &&
            temp.AsSpan(0,query.Length).SequenceEqual(query), "DNS-SD PTR browse across native bootstrap");
        Check(c.Radio(true,answer,answer.Length)==answer.Length && device.ReadPacket(senderBinding.Token,temp)==answer.Length &&
            temp.AsSpan(0,answer.Length).SequenceEqual(answer), "unicast PTR answer across native bootstrap");
        var wrongId=answer.ToArray(); wrongId[48]^=1;
        Check(c.Radio(true,wrongId,wrongId.Length)==0, "reject different legacy DNS transaction");
        ulong selection = device.SelectOutbound(senderBinding.Token,49155,39241);
        var senderSyn = SenderSegment(false,2,100,0);
        var phoneSynAck = SenderSegment(true,0x12,650,101);
        var senderAck = SenderSegment(false,0x10,101,651);
        Check(c.Radio(true,phoneSynAck,phoneSynAck.Length)==0, "early SYN-ACK rejected");
        Check(device.WritePacket(senderBinding.Token,senderSyn) && c.Radio(false,temp,temp.Length)==senderSyn.Length &&
            temp.AsSpan(0, senderSyn.Length).SequenceEqual(senderSyn), "selected Windows SYN");
        Check(c.Radio(true,phoneSynAck,phoneSynAck.Length)==phoneSynAck.Length &&
            device.ReadPacket(senderBinding.Token,temp)==phoneSynAck.Length &&
            temp.AsSpan(0,phoneSynAck.Length).SequenceEqual(phoneSynAck), "phone SYN-ACK matched local SYN");
        Check(device.ReadBinding()?.Stage==Ax101LinkStage.Bootstrap && device.WritePacket(senderBinding.Token,senderAck) &&
            c.Radio(false,temp,temp.Length)==senderAck.Length && device.ReadBinding()?.Stage==Ax101LinkStage.Proven,
            "matching final ACK promotes the native binding");
        device.ReleaseOutbound(senderBinding.Token, selection);
        Check(c.Radio(true,phoneSynAck,phoneSynAck.Length)==0, "revoked sender scope closed even on proven link");
        Check(c.Stage(0) && device.ReadBinding() == null && c.Stage(2), "withdraw and establish bootstrap");
        var boot = device.ReadBinding();
        Check(boot is { Stage: Ax101LinkStage.Bootstrap, Local: Local, Peer: Peer } && boot.Token != binding!.Token,
            "native bootstrap token");
        Check(c.Radio(true, sampleRx, sampleRx.Length) == 0, "native bootstrap rejects early application data");
        var host = new Tun();
        int opens = 0;
        var state = Ax101HostState.Waiting;
        var api = new Ax101IpPump(device, _ => { opens++; return new(host, 14); }, v => Volatile.Write(ref state, v));
        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var run = Task.Run(() => api.RunAsync(cancel.Token));
        try
        {
            await Until(() => Volatile.Read(ref state).Binding == boot);
            var syn = Handshake(boot!, true);
            var reply = Handshake(boot!, false);
            Check(c.Radio(true, syn, syn.Length) == syn.Length, "native bootstrap accepts TCP SYN");
            host.FromWindows.Enqueue(reply);
            int handshakeBytes = 0;
            await Until(() => { handshakeBytes = c.Radio(false, temp, temp.Length); return handshakeBytes != 0; });
            await Until(() => host.ToWindows.Count == 1);
            Check(handshakeBytes == reply.Length && temp.AsSpan(0, handshakeBytes).SequenceEqual(reply) &&
                host.ToWindows.TryDequeue(out var hello) && hello.SequenceEqual(syn), "native restricted handshake");
            Check(c.Stage(1) && device.ReadBinding() == boot! with { Stage = Ax101LinkStage.Proven }, "native promotion in place");
            Check(c.Radio(true, sampleRx, sampleRx.Length) == sampleRx.Length, "C admitted inbound");
            host.FromWindows.Enqueue(sampleTx);
            int count = 0;
            await Until(() => { count = c.Radio(false, temp, temp.Length); return count != 0; });
            await Until(() => host.ToWindows.Count == 1);
            Check(Volatile.Read(ref state).Binding?.Stage == Ax101LinkStage.Proven && opens == 1 && host.Closed == 0 &&
                count == sampleTx.Length && temp.SequenceEqual(sampleTx) && host.ToWindows.Single().SequenceEqual(sampleRx),
                "production managed pump and C exchange preserve complete MTU packets both ways");
        }
        finally
        {
            cancel.Cancel();
            try { await run; } catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        }
        Check(host.Closed == 1 && Volatile.Read(ref state) == Ax101HostState.Waiting, "native bridge shutdown");
        Console.WriteLine("Managed IPv6 pump passed native restricted handshake, in-place promotion, both data directions, token/port rejection and cleanup.");
    }

    private static byte[] Handshake(Ax101Binding binding, bool fromPeer)
    {
        ulong source = fromPeer ? binding.Peer : binding.Local, dest = fromPeer ? binding.Local : binding.Peer;
        byte[] p = Tcp(source, dest, fromPeer, 0)[..64];
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4), 24);
        p[52] = 0x60;
        p[53] = fromPeer ? (byte)0xc2 : (byte)0x52;
        p[60] = 2; p[61] = 4; BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(62), 1440);
        return p;
    }

    private static byte[] SenderSegment(bool fromPeer, byte flags, uint seq, uint ack)
    {
        var p = Tcp(fromPeer ? Peer : Local, fromPeer ? Local : Peer, fromPeer, 0)[..60];
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4),20);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(40),(ushort)(fromPeer ? 39241 : 49155));
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(42),(ushort)(fromPeer ? 49155 : 39241));
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(44),seq);
        BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(48),ack);
        p[53]=flags;
        SetTransportChecksum(p,56);
        return p;
    }

    private static byte[] DiscoveryDatagram(bool answer)
    {
        byte[] dns = Convert.FromHexString((answer ? "123484000001000100000000" : "123400000001000000000000") +
            "075F61697264726F70045F746370056C6F63616C00000C0001" +
            (answer ? "C00C000C00010000007800080550686F6E65C00C" : ""));
        byte[] p = new byte[48+dns.Length];
        p[0]=0x60; p[6]=17; p[7]=255;
        AwdlLink.LinkLocal(answer ? Peer : Local).CopyTo(p,8);
        (answer ? AwdlLink.LinkLocal(Local) : IPAddress.Parse("ff02::fb").GetAddressBytes()).CopyTo(p,24);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4),(ushort)(p.Length-40));
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(40),(ushort)(answer ? 5353 : 49156));
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(42),(ushort)(answer ? 49156 : 5353));
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(44),(ushort)(p.Length-40));
        dns.CopyTo(p,48); SetTransportChecksum(p,46); return p;
    }

    private static void SetTransportChecksum(byte[] p, int offset)
    {
        uint sum=(uint)(p.Length-40+p[6]);
        for (int i=8;i<p.Length;i+=2)
            sum+=(uint)((p[i]<<8) | (i+1<p.Length ? p[i+1] : 0));
        while (sum>65535) sum=(sum&65535)+(sum>>16);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(offset), unchecked((ushort)~sum));
    }

    private static byte[] Describe(Ax101Binding binding)
    {
        var wire = new byte[32];
        wire[0] = 1;
        wire[4] = (byte)binding.Stage;
        BinaryPrimitives.WriteUInt64LittleEndian(wire.AsSpan(8), binding.Token);
        for (int i = 0; i < 6; i++)
        {
            wire[16 + i] = (byte)(binding.Local >> (40 - i * 8));
            wire[22 + i] = (byte)(binding.Peer >> (40 - i * 8));
        }
        return wire;
    }

    private static byte[] Tcp(ulong from, ulong to, bool inbound, int tag)
    {
        var p = new byte[1500];
        p[0] = 0x60; p[6] = 6; p[7] = 64;
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4), (ushort)(p.Length - 40));
        AwdlLink.LinkLocal(from).CopyTo(p, 8); AwdlLink.LinkLocal(to).CopyTo(p, 24);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(40), (ushort)(inbound ? 46055 : 8773));
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(42), (ushort)(inbound ? 8773 : 46055));
        p[52] = 0x50; p[^1] = (byte)tag;
        return p;
    }

    private static void Reject(byte[] sample)
    {
        try { _ = Ax101IpDevice.DecodeBinding(sample); }
        catch (InvalidDataException) { return; }
        throw new Exception("Malformed binding accepted");
    }

    private static async Task Until(Func<bool> test)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (!test()) await Task.Delay(5, deadline.Token);
    }
    private static void Check(bool ok, string reason)
    {
        if (!ok) throw new InvalidDataException(reason);
    }
}
