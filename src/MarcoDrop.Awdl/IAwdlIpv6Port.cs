namespace MarcoDrop.Awdl;

/// <summary>One selected peer, driven serially by the radio owner using the link's clock.</summary>
public interface IAwdlIpv6Port : IDisposable
{
    /// <summary>Offer one queued host datagram to the link. A closed transmit window can be retried.</summary>
    bool TryForwardToRadio(AwdlLink link, long nowUs);

    /// <summary>Deliver verified data from this peer and channel. Returns the number accepted by the host.</summary>
    int DeliverFromRadio(AwdlLink link, ReadOnlyMemory<byte> mpdu, AwdlChannel channel, long nowUs);
}
