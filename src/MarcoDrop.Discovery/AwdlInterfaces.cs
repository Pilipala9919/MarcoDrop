using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;

namespace MarcoDrop.Discovery;

public sealed record AwdlInterface(string Id, string Name, int Index, IPAddress Address);

[SupportedOSPlatform("windows")]
public static class AwdlInterfaces
{
    // The ESP32-S3 OWL bridge passes this requested GUID to Wintun. Requiring
    // the opt-in host name as well excludes the bridge's default configuration.
    public const string BridgeName = "MarcoDrop-AWDL";
    private static readonly Guid BridgeId = new("6f776c30-6177-646c-8a5e-3077696e3031");
    public const string Ax101Name = "MarcoDrop-AX101";
    public const int Ax101ReceiverPort = 8773;
    public const int Ax101DirectDiscoverPort = Ax101MdnsClaim.DirectDiscoverPort;
    internal static readonly Guid Ax101Id = new("630eaf94-fad4-4323-901b-fd2481db0a18");

    public static bool IsAx101(string id, string name) =>
        Guid.TryParse(id, out var guid) && guid == Ax101Id && string.Equals(name, Ax101Name, StringComparison.OrdinalIgnoreCase);

    public static IReadOnlyList<AwdlInterface> FindAvailable() => FindMatching(adapter =>
        IsAx101(adapter.Id, adapter.Name) || (string.Equals(adapter.Name, BridgeName, StringComparison.OrdinalIgnoreCase)
        && Guid.TryParse(adapter.Id, out var id) && id == BridgeId));

    internal static IReadOnlyList<AwdlInterface> FindMatching(Func<NetworkInterface, bool> matches)
    {
        var result = new List<AwdlInterface>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!matches(adapter)
                || adapter.OperationalStatus != OperationalStatus.Up
                || !adapter.Supports(NetworkInterfaceComponent.IPv6))
                continue;

            try
            {
                var properties = adapter.GetIPProperties();
                var index = properties.GetIPv6Properties()?.Index ?? 0;
                if (index <= 0) continue;

                bool ax101 = IsAx101(adapter.Id, adapter.Name);
                var native = new List<AwdlInterface>(1);
                foreach (var ip in properties.UnicastAddresses)
                {
                    if (ip.Address.IsIPv6LinkLocal && (ip.Address.ScopeId == 0 || ip.Address.ScopeId == index)
                        && ip.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)
                    {
                        var address = new IPAddress(ip.Address.GetAddressBytes(), index);
                        var item = new AwdlInterface(adapter.Id, adapter.Name, index, address);
                        if (!ax101) result.Add(item);
                        else if (ip.PrefixOrigin == PrefixOrigin.Manual && Ax101Traffic.IsAwdlAddress(address.GetAddressBytes()))
                            native.Add(item);
                    }
                }
                if (native.Count == 1) result.Add(native[0]);
            }
            catch (NetworkInformationException)
            {
                // The bridge removes its adapter when stopped; ignore a stale snapshot.
            }
        }
        return result;
    }
}
