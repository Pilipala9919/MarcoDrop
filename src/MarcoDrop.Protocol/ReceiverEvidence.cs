using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace MarcoDrop.Protocol;

// Per receiver instance. Counts successful handshakes, flushed discovery replies,
// parsed offers (including declines), and files committed after consent.
public sealed record ReceiverEvidenceSnapshot(long RemoteTls, long RemoteDiscover, long RemoteAsk, long RemoteConfirmedFiles);

public sealed class ReceiverEvidence
{
    private readonly object sync = new();
    private long tls, discover, ask, files;

    public ReceiverEvidenceSnapshot Snapshot()
    {
        lock (sync) return new(tls, discover, ask, files);
    }

    internal void Record(PeerOrigin origin, ReceiverStage stage, int fileCount = 0)
    {
        if (origin != PeerOrigin.RemoteOnBoundLink) return;
        lock (sync)
        {
            switch (stage)
            {
                case ReceiverStage.TlsEstablished: ++tls; break;
                case ReceiverStage.DiscoverReplied: ++discover; break;
                case ReceiverStage.AskParsed: ++ask; break;
                case ReceiverStage.FilesCommitted: files += fileCount; break;
            }
        }
    }
}

internal enum ReceiverStage { TlsEstablished, DiscoverReplied, AskParsed, FilesCommitted }
internal enum PeerOrigin { Unknown, Local, RemoteOnBoundLink }

internal static class PeerAddress
{
    internal static PeerOrigin Classify(Socket socket, IPAddress bound)
    {
        try
        {
            return Classify(bound, (socket.LocalEndPoint as IPEndPoint)?.Address,
                (socket.RemoteEndPoint as IPEndPoint)?.Address, LocalUnicastAddresses);
        }
        // Classification is diagnostic. An address disappearing must never interrupt a transfer.
        catch (Exception e) when (e is SocketException or InvalidOperationException)
        {
            return PeerOrigin.Unknown;
        }
    }

    internal static PeerOrigin Classify(IPAddress bound, IPAddress? local, IPAddress? peer, Func<IEnumerable<IPAddress>> localAddresses)
    {
        if (peer is null) return PeerOrigin.Unknown;
        if (peer.IsIPv4MappedToIPv6) peer = peer.MapToIPv4();
        if (IPAddress.IsLoopback(peer) || SameBytes(peer, bound)) return PeerOrigin.Local;
        bool boundIsCurrent = false;
        try
        {
            foreach (var address in localAddresses())
            {
                // A local alias, including one on a different interface, is never positive remote evidence.
                if (SameBytes(peer, address)) return PeerOrigin.Local;
                if (address.Equals(bound)) boundIsCurrent = true;
            }
        }
        catch (Exception e) when (e is NetworkInformationException or SocketException or InvalidOperationException
            or NotSupportedException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return PeerOrigin.Unknown;
        }
        if (boundIsCurrent && bound.IsIPv6LinkLocal && bound.ScopeId > 0 && bound.Equals(local)
            && peer.IsIPv6LinkLocal && peer.ScopeId == bound.ScopeId) return PeerOrigin.RemoteOnBoundLink;
        return PeerOrigin.Unknown;
    }

    private static bool SameBytes(IPAddress left, IPAddress right)
    {
        if (right.IsIPv4MappedToIPv6) right = right.MapToIPv4();
        return left.AddressFamily == right.AddressFamily && left.GetAddressBytes().AsSpan().SequenceEqual(right.GetAddressBytes());
    }

    private static IEnumerable<IPAddress> LocalUnicastAddresses()
    {
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            var properties = adapter.GetIPProperties();
            foreach (var entry in properties.UnicastAddresses)
            {
                var address = entry.Address;
                if (address.IsIPv6LinkLocal && address.ScopeId == 0 && properties.GetIPv6Properties() is { } ipv6)
                    address = new IPAddress(address.GetAddressBytes(), ipv6.Index);
                yield return address;
            }
        }
    }
}
