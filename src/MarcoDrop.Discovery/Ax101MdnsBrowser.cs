using System.Buffers.Binary;
using System.Net;
using System.Text;
using static MarcoDrop.Discovery.AirDropPeerBrowser;

namespace MarcoDrop.Discovery;

// One search on one radio binding. This uses the pump's already filtered IPv6
// path. The desktop receiver remains the sole owner of its UDP/5353 socket.
internal sealed class Ax101MdnsBrowser(Ax101Traffic traffic)
{
    private Search? active;
    private bool ended;

    internal Session Start(int scope, Action<string>? diagnosticLog, string? localInstanceId = null)
    {
        if (scope <= 0) throw new ArgumentOutOfRangeException(nameof(scope));
        var search = new Search(scope, localInstanceId);
        lock (traffic)
        {
            if (ended) throw new Ax101BindingLostException();
            if (active != null) throw new InvalidOperationException("已有一次 AX101 接收设备查找正在进行。");
            active = search;
        }
        Report(diagnosticLog, $"发件 mDNS 开始（AX101 接口 {scope}）。");
        return new(this, traffic, search, diagnosticLog);
    }

    internal void EndBinding()
    {
        lock (traffic) { active = null; ended = true; }
    }

    internal static void Report(Action<string>? diagnosticLog, string message)
    {
        try { diagnosticLog?.Invoke(message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { System.Diagnostics.Trace.TraceWarning("发件 mDNS 日志写入失败。{0}", ex.Message); }
    }

    internal sealed class Session(Ax101MdnsBrowser owner, Ax101Traffic traffic, Search search, Action<string>? diagnosticLog) : IDisposable
    {
        private bool disposed;

        internal IReadOnlyList<AirDropPeer> Snapshot()
        {
            lock (traffic)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                if (!ReferenceEquals(owner.active, search)) throw new Ax101BindingLostException();
                return search.Resolve(Environment.TickCount64);
            }
        }

        public void Dispose()
        {
            string summary;
            lock (traffic)
            {
                if (disposed) return;
                disposed = true;
                if (ReferenceEquals(owner.active, search)) owner.active = null;
                summary = search.Summary(Environment.TickCount64);
            }
            Report(diagnosticLog, summary);
        }
    }

    // Called by the pump under the traffic lock, once per freshly read, admitted packet.
    internal void ObserveAllowed(ReadOnlySpan<byte> packet, long now) => active?.Observe(traffic, packet, now);

    internal bool TryWriteQuery(long now, Func<byte[], bool> write) => active?.TryWrite(traffic, now, write) == true;

    internal sealed class Search
    {
        private readonly int scope;
        private readonly string? localInstanceId;
        internal Search(int scope, string? localInstanceId = null)
            => (this.scope, this.localInstanceId) = (scope, localInstanceId);

        private readonly Dictionary<IPAddress, Records> stations = [];
        private readonly Dictionary<IPAddress, long> recentClaims = [];
        internal const int ClaimLifetimeMs = 30_000;
        private int matchedProbes;
        private readonly Queue<(string Owner, ushort Type)> pending = [];
        private long nextRound, nextAttempt;
        private int rounds, writes, blockedWrites, queriesReceived, responsesReceived, malformed, ptr, srv, txt, aaaa;
        private int ptrWrites, srvWrites, txtWrites, aaaaWrites;

        internal bool TryWrite(Ax101Traffic traffic, long now, Func<byte[], bool> write)
        {
            if (now < nextAttempt) return false;
            if (pending.Count == 0)
            {
                if (now < nextRound) return false;
                pending.Enqueue((Service, Ptr));
                foreach (var q in stations.Values.SelectMany(x => x.MissingQuestions(now)).Distinct().Take(48))
                {
                    if (q.Owner.Split('.').All(l => Encoding.UTF8.GetByteCount(l) is > 0 and <= 63) &&
                        Encoding.UTF8.GetByteCount(q.Owner) <= 253) pending.Enqueue(q);
                }
                nextRound = now + (rounds++ switch { 0 => 1000, 1 => 2000, _ => 4000 });
            }
            var (owner, type) = pending.Peek();
            var packet = Ax101MdnsWire.Query(traffic.LocalAddress, owner, type);
            // The scoped AAAA exception is held only while this exact query is
            // synchronously offered to the existing packet admission gate.
            if (type == Aaaa) traffic.WatchReceiverHost(owner, true);
            try
            {
                if (!write(packet))
                {
                    blockedWrites++;
                    nextAttempt = now + 150;
                    return false;
                }
                writes++;
                switch (type)
                {
                    case Ptr: ptrWrites++; break;
                    case Srv: srvWrites++; break;
                    case Txt: txtWrites++; break;
                    case Aaaa: aaaaWrites++; break;
                }
                pending.Dequeue();
                nextAttempt = now + 30;
                return true;
            }
            finally { if (type == Aaaa) traffic.WatchReceiverHost(owner, false); }
        }

        internal void Observe(Ax101Traffic traffic, ReadOnlySpan<byte> packet, long now)
        {
            if (packet.Length < 60 || packet[6] != 17 ||
                BinaryPrimitives.ReadUInt16BigEndian(packet[42..]) != 5353 ||
                !traffic.AcceptsReceiver(packet[8..24])) return;
            if ((packet[50] & 0x80) == 0)
            {
                queriesReceived++;
                if (Ax101MdnsClaim.ClaimsRemoteService(packet, localInstanceId))
                {
                    var source = new IPAddress(packet[8..24], scope);
                    if (recentClaims.Count >= 16 && !recentClaims.ContainsKey(source))
                        recentClaims.Remove(recentClaims.MinBy(pair => pair.Value).Key);
                    recentClaims[source] = now;
                    matchedProbes++;
                }
                return;
            }
            if (BinaryPrimitives.ReadUInt16BigEndian(packet[40..]) != 5353) return;
            responsesReceived++;
            var answers = new List<Answer>();
            if (!Ax101Traffic.VerifyTransportChecksum(packet) || !Ax101MdnsWire.TryReadAnswers(packet[48..], answers))
            {
                malformed++;
                return;
            }
            var station = new IPAddress(packet[8..24]);
            // Never join one station's PTR/SRV with another station's address.
            // A proxied AAAA for a different AWDL station cannot authorize dialing it.
            answers.RemoveAll(a => a.Type switch
            {
                Ptr => !a.Owner.Equals(Service, StringComparison.OrdinalIgnoreCase),
                Srv or Txt => !a.Owner.EndsWith("." + Service, StringComparison.OrdinalIgnoreCase),
                Aaaa => !IPAddress.TryParse(a.Value, out var address) || !address.Equals(station),
                _ => true
            });
            if (answers.Count == 0) return;
            if (!stations.TryGetValue(station, out var records))
            {
                if (stations.Count >= 16) return;
                stations[station] = records = new Records();
            }
            records.ApplyPacket(answers, now);
            foreach (var a in answers)
            {
                switch (a.Type) { case Ptr: ptr++; break; case Srv: srv++; break; case Txt: txt++; break; case Aaaa: aaaa++; break; }
            }
        }

        internal IReadOnlyList<AirDropPeer> Resolve(long now) => stations.SelectMany(pair =>
            pair.Value.Resolve(scope, address => new IPAddress(address.GetAddressBytes()).Equals(pair.Key), now))
            .Concat(recentClaims.Where(pair => now - pair.Value < ClaimLifetimeMs).OrderByDescending(pair => pair.Value)
                .Select(pair => new AirDropPeer(pair.Key.ToString(), new(pair.Key, Ax101MdnsClaim.DirectDiscoverPort))))
            .DistinctBy(peer => peer.Endpoint).Take(16).ToArray();

        internal string Summary(long now) =>
            $"发件 mDNS（AX101 接口 {scope}）查询轮次={rounds}，驱动接受查询={writes}（PTR/SRV/TXT/AAAA={ptrWrites}/{srvWrites}/{txtWrites}/{aaaaWrites}），写入未就绪或被过滤={blockedWrites}，" +
            $"对端查询={queriesReceived}，实例抢注权威记录匹配={matchedProbes}，对端应答={responsesReceived}，无效应答={malformed}，" +
            $"记录 PTR/SRV/TXT/AAAA={ptr}/{srv}/{txt}/{aaaa}，当前 DNS 候选={Resolve(now).Count}。";
    }
}
