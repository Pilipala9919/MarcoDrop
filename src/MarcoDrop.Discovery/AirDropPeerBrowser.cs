using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Runtime.Versioning;
using System.Threading.Channels;
using System.Text;

namespace MarcoDrop.Discovery;

public sealed record AirDropPeer(string Name, IPEndPoint Endpoint, bool? SupportsDvZip = null);

public static class AirDropPeerBrowser
{
    internal const string Service = "_airdrop._tcp.local";
    internal const ushort Ptr = 12, Txt = 16, Aaaa = 28, Srv = 33;
    internal sealed record Answer(string Owner, ushort Type, string Value, int Port, uint Ttl, bool Flush = false);

    [SupportedOSPlatform("windows")]
    public static Task<IReadOnlyList<AirDropPeer>> BrowseAsync(AwdlInterface adapter,
        IPAddress peerAddress, CancellationToken cancellationToken)
    {
        if (!peerAddress.IsIPv6LinkLocal || peerAddress.ScopeId != adapter.Index || adapter.Address.Equals(peerAddress))
            throw new IOException("用于发现的 AX101 对端或接口已更换。");
        return BrowseBoundAsync(adapter, peerAddress.Equals, cancellationToken, singlePeer: true);
    }

    [SupportedOSPlatform("windows")]
    internal static async Task<IReadOnlyList<AirDropPeer>> BrowseBoundAsync(AwdlInterface adapter,
        Func<IPAddress, bool> acceptsReceiver, CancellationToken cancellationToken,
        bool singlePeer = false, Action<string, bool>? observeHost = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!AwdlInterfaces.IsAx101(adapter.Id, adapter.Name) || adapter.Index <= 0 ||
            !adapter.Address.IsIPv6LinkLocal || adapter.Address.ScopeId != adapter.Index ||
            !AwdlInterfaces.FindAvailable().Contains(adapter))
            throw new IOException("用于发现的 AX101 对端或接口已更换。");

        var answers = Channel.CreateBounded<Answer>(new BoundedChannelOptions(512)
        {
            SingleReader = true, FullMode = BoundedChannelFullMode.DropOldest
        });
        var sessions = new Dictionary<(string, ushort), IDisposable>();
        var watchedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var records = new Records();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));

        void Subscribe(string owner, ushort type)
        {
            var key = (owner.ToLowerInvariant(), type);
            if (sessions.ContainsKey(key) || sessions.Count >= 50) return;
            if (type == Aaaa && watchedHosts.Add(owner)) observeHost?.Invoke(owner, true);
            sessions.Add(key, ScopedMdnsQuery.Start(adapter.Index, owner, type,
                answer => answers.Writer.TryWrite(answer),
                error => answers.Writer.TryComplete(new Win32Exception(error, "Windows 无法在专用 AX101 接口上查询隔空投送服务。"))));
        }
        try
        {
            Subscribe(Service, Ptr);
            while (await answers.Reader.WaitToReadAsync(deadline.Token).ConfigureAwait(false))
            {
                deadline.Token.ThrowIfCancellationRequested();
                for (int i = 0; i < 512 && answers.Reader.TryRead(out var answer); i++)
                    records.Apply(answer, Environment.TickCount64);
                long now = Environment.TickCount64;
                foreach (var instance in records.Instances(now))
                {
                    Subscribe(instance, Srv);
                    Subscribe(instance, Txt);
                    foreach (var target in records.Targets(instance, now)) Subscribe(target, Aaaa);
                }
                if (singlePeer)
                {
                    var ready = records.Resolve(adapter.Index, acceptsReceiver, now);
                    if (ready.Any(p => p.SupportsDvZip.HasValue)) return ready;
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested) { }
        finally
        {
            foreach (var host in watchedHosts) observeHost?.Invoke(host, false);
            answers.Writer.TryComplete();
            Win32Exception? stopError = null;
            foreach (var session in sessions.Values)
            {
                try { session.Dispose(); }
                catch (Win32Exception e) { stopError ??= e; }
            }
            if (stopError is not null) throw stopError;
        }
        cancellationToken.ThrowIfCancellationRequested();
        return records.Resolve(adapter.Index, acceptsReceiver, Environment.TickCount64);
    }

    internal static bool TryDecodeDnsName(ReadOnlySpan<byte> packet, int offset, out string name, out int nextOffset)
    {
        name = "";
        nextOffset = offset;
        var labels = new List<string>(6);
        int cursor = offset;
        int resumeOffset = -1;
        int wireLength = 1;
        for (int step = 0; step < 64; step++)
        {
            if ((uint)cursor >= (uint)packet.Length) return false;
            byte len = packet[cursor];
            if ((len & 0xC0) == 0xC0)
            {
                if (cursor + 1 >= packet.Length) return false;
                if (resumeOffset < 0) resumeOffset = cursor + 2;
                int target = ((len & 0x3F) << 8) | packet[cursor + 1];
                if (target >= cursor || target < 12) return false;
                cursor = target;
                continue;
            }
            if ((len & 0xC0) != 0) return false;
            if (len == 0)
            {
                nextOffset = resumeOffset >= 0 ? resumeOffset : cursor + 1;
                name = string.Join('.', labels);
                return true;
            }
            cursor++;
            wireLength += len + 1;
            if (cursor + len > packet.Length || wireLength > 255) return false;
            string label = Encoding.UTF8.GetString(packet.Slice(cursor, len));
            // Keep escaped label boundaries in unrelated records of a mixed response.
            labels.Add(label.Replace("\\", "\\\\").Replace(".", "\\."));
            cursor += len;
        }
        return false;
    }

    internal sealed class Records
    {
        private readonly Dictionary<(string Owner, ushort Type, string Value, int Port), (long Until, long Seen)> entries = [];

        internal void ApplyPacket(IReadOnlyList<Answer> packet, long now)
        {
            // Cache-flush affects the complete RRSet, never other stations. Allow the
            // one-second grace for a multi-packet RRSet, per RFC 6762 section 10.2.
            foreach (var group in packet.Where(a => a.Flush && a.Ttl > 0 && a.Type != Ptr)
                         .GroupBy(a => (a.Owner.ToLowerInvariant(), a.Type)))
            {
                foreach (var key in entries.Keys.Where(k => (k.Owner, k.Type) == group.Key).ToArray())
                {
                    var cached = entries[key];
                    if (now - cached.Seen >= 1000)
                        entries[key] = (Math.Min(cached.Until, now + 1000), cached.Seen);
                }
            }
            foreach (var answer in packet) Apply(answer, now);
        }

        internal void Apply(Answer answer, long now)
        {
            string owner = answer.Owner.TrimEnd('.').ToLowerInvariant();
            string value = answer.Value.TrimEnd('.').ToLowerInvariant();
            if (owner.Length is 0 or > 253 || value.Length is 0 or > 253 ||
                owner.Any(char.IsControl) || value.Any(char.IsControl)) return;
            bool instance = Instance(owner);
            bool relevant = answer.Type switch
            {
                Ptr => owner == Service && Instance(value),
                Srv => instance && Host(value) && answer.Port is > 0 and <= 65535,
                Txt => instance && uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out _),
                Aaaa => Host(owner) && IPAddress.TryParse(value, out var a) && a.IsIPv6LinkLocal && a.ScopeId == 0,
                _ => false
            };
            if (!relevant) return;
            var key = (owner, answer.Type, value, answer.Port);
            if (answer.Ttl == 0) entries.Remove(key);
            else if (entries.Count < 256 || entries.ContainsKey(key)) entries[key] = (now + Math.Min(answer.Ttl, 120u) * 1000L, now);
        }

        private static bool Instance(string value) =>
            value.EndsWith("." + Service, StringComparison.Ordinal) &&
            value.Length > Service.Length + 1 && value.Length <= Service.Length + 64 &&
            !value[..^(Service.Length + 1)].Contains('.');
        private static bool Host(string value) => value.EndsWith(".local", StringComparison.Ordinal) &&
            value.Length > 6 && value.Length <= 253 && !value.Any(c => c == '\\' || c == '/' || char.IsWhiteSpace(c));

        private IEnumerable<(string Value, int Port)> Find(string owner, ushort type, long now) =>
            entries.Where(x => x.Value.Until > now && x.Key.Owner == owner && x.Key.Type == type)
                .Select(x => (x.Key.Value, x.Key.Port));
        internal IEnumerable<string> Instances(long now) => Find(Service, Ptr, now).Select(x => x.Value).Take(16);
        internal IEnumerable<string> Targets(string instance, long now) => Find(instance, Srv, now).Select(x => x.Value).Distinct();

        internal IEnumerable<(string Owner, ushort Type)> MissingQuestions(long now)
        {
            foreach (var instance in Instances(now))
            {
                var targets = Targets(instance, now).ToArray();
                if (targets.Length == 0) yield return (instance, Srv);
                if (!Find(instance, Txt, now).Any()) yield return (instance, Txt);
                foreach (var host in targets)
                    if (!Find(host, Aaaa, now).Any()) yield return (host, Aaaa);
            }
        }

        internal IReadOnlyList<AirDropPeer> Resolve(IPAddress peer, long now) => Resolve(peer.ScopeId, peer.Equals, now);

        internal IReadOnlyList<AirDropPeer> Resolve(long scope, Func<IPAddress, bool> acceptsReceiver, long now)
        {
            var result = new List<AirDropPeer>();
            foreach (var instance in Instances(now))
            {
                var servers = Find(instance, Srv, now).Take(2).ToArray();
                if (servers.Length != 1) continue;
                var (target, port) = servers[0];
                var txt = Find(instance, Txt, now).Take(2).ToArray();
                if (txt.Length > 1) continue;
                uint? flags = txt.Length == 1 ? uint.Parse(txt[0].Value, CultureInfo.InvariantCulture) : null;
                if (flags.HasValue && (flags.Value & 0x0c) == 0) continue;
                foreach (var rr in Find(target, Aaaa, now))
                {
                    var address = new IPAddress(IPAddress.Parse(rr.Value).GetAddressBytes(), scope);
                    if (!acceptsReceiver(address)) continue;
                    var endpoint = new IPEndPoint(address, port);
                    if (!result.Any(r => r.Endpoint.Equals(endpoint)))
                        result.Add(new(target[..^6], endpoint, flags.HasValue ? (flags.Value & 2) != 0 : null));
                }
            }
            return result;
        }
    }
}
