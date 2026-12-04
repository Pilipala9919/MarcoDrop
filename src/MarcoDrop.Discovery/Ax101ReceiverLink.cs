using System.Runtime.Versioning;
using MarcoDrop.Awdl;

namespace MarcoDrop.Discovery;

/// <summary>A verified frame on this radio generation's monotonic timebase.
/// The ownership of Frame remains valid through the next radio read.</summary>
public readonly record struct Ax101AwdlReception(ReadOnlyMemory<byte> Frame, AwdlChannel Channel, long ReceivedAtUs);

/// <summary>A live radio owner that has already initialized the MAC and permitted social channel.
/// WaitAsync is signaled by incoming AWDL traffic, disconnect, cancellation or the requested timer.
/// A disconnect or reset ends the generation and must terminate the wait/read loop.</summary>
public interface IAx101ReceiverRadio : IAwdlPeerRadio
{
    ulong LocalMac { get; }
    AwdlChannel DiscoveryChannel { get; }
    long NowUs { get; }
    bool TryRead(out Ax101AwdlReception frame);
    ValueTask WaitAsync(TimeSpan maximumWait, CancellationToken cancellationToken);
}

/// <summary>Connect the radio event loop and the dedicated Windows receiver interface.
/// The desktop receiver discovers this interface by its fixed GUID, then binds TLS and DNS-SD to it.</summary>
public static class Ax101ReceiverLink
{
    [SupportedOSPlatform("windows")]
    public static Task RunAsync(IAx101ReceiverRadio radio, string hostLabel, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(radio);
        return RunAsync(radio, hostLabel, peer => Ax101Ipv6Bridge.Open(radio.LocalMac, peer), cancellationToken);
    }

    internal static async Task RunAsync(IAx101ReceiverRadio radio, string hostLabel,
        Func<ulong, IAwdlIpv6Port> openPort, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var service = new AwdlPeerService(radio.LocalMac, radio.DiscoveryChannel, hostLabel,
            radio.NowUs, radio, openPort);
        service.Tick(radio.NowUs);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int count = 0;
            while (count < 64 && radio.TryRead(out var item))
            {
                if (item.ReceivedAtUs >= 0 && item.ReceivedAtUs <= radio.NowUs)
                    service.Receive(item.Frame, item.Channel, item.ReceivedAtUs);
                count++;
            }
            service.Tick(radio.NowUs);
            if (count == 64) continue;
            long waitUs = Math.Clamp(service.NextWakeUs - radio.NowUs, 1_000L, 100_000L);
            await radio.WaitAsync(TimeSpan.FromTicks(waitUs * 10), cancellationToken).ConfigureAwait(false);
        }
    }
}
