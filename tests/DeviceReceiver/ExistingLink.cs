using MarcoDrop.Discovery;
using Microsoft.Win32;

internal static class ExistingLink
{
    // DeviceReceiver alone opts into this existing, externally supplied link.
    // Wintun permits a custom device description, so check the installed driver
    // description and service through the specific adapter's PnP identity.
    internal static IReadOnlyList<AwdlInterface> Find() => AwdlInterfaces.FindMatching(adapter =>
        adapter.Name == "awdl0" && (int)adapter.NetworkInterfaceType == 53
        && Guid.TryParse(adapter.Id, out var id) && HasWintunDriver(id));

    private static bool HasWintunDriver(Guid id)
    {
        const string networkClass = "{4d36e972-e325-11ce-bfc1-08002be10318}";
        const string control = @"SYSTEM\CurrentControlSet\Control";
        try
        {
            using var connection = Registry.LocalMachine.OpenSubKey($@"{control}\Network\{networkClass}\{id:B}\Connection");
            if (connection?.GetValue("PnpInstanceId") is not string pnp) return false;
            using var device = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{pnp}");
            if (!string.Equals(device?.GetValue("Service") as string, "wintun", StringComparison.OrdinalIgnoreCase)
                || device?.GetValue("Driver") is not string driver) return false;
            using var settings = Registry.LocalMachine.OpenSubKey($@"{control}\Class\{driver}");
            return Guid.TryParse(settings?.GetValue("NetCfgInstanceId") as string, out var bound) && bound == id
                && string.Equals(settings?.GetValue("ComponentId") as string, "Wintun", StringComparison.OrdinalIgnoreCase)
                && string.Equals(settings?.GetValue("DriverDesc") as string, "Wintun Userspace Tunnel", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return false;
        }
    }
}
