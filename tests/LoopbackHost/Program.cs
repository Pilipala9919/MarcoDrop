using System.Net;
using System.Net.NetworkInformation;
using MarcoDrop.Protocol;

// The optional test gate lives outside the inbox so even staging is visible to the client.
bool gated = args is [_, "--gated", _];
if ((!gated && args.Length != 1) || !Directory.Exists(args[0]) || Directory.EnumerateFileSystemEntries(args[0]).Any())
    return 2;
if (gated && (!Directory.Exists(args[2]) || Directory.EnumerateFileSystemEntries(args[2]).Any()))
    return 2;
var names = new HashSet<string>(StringComparer.Ordinal)
    { "photo.txt", "明信片.txt", "note.txt", "._note.txt", "IMG_8370.PNG", "IMG_8371.PNG" };
var options = new ReceiverOptions("测试电脑", args[0]) { BindAddress = IPAddress.Loopback };
int nextOffer = 0;
int listenPort = 0;
async Task<bool> Confirm(TransferOffer offer, CancellationToken token)
{
    if (!offer.FileNames.All(names.Contains)) return false;
    if (!gated) return true;
    var gate = Path.Combine(args[2], Interlocked.Increment(ref nextOffer).ToString());
    await File.WriteAllTextAsync(gate + ".pending", "", token);
    // In the reset test, witness the exact loopback connection before and
    // after the client aborts it. The Python client waits for both markers.
    int watchedPort = File.Exists(gate + ".watch") ? int.Parse(await File.ReadAllTextAsync(gate + ".watch", token)) : 0;
    bool sawOpen = false;
    while (true)
    {
        if (watchedPort != 0)
        {
            bool present = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections().Any(row =>
                row.LocalEndPoint.Equals(new IPEndPoint(IPAddress.Loopback, listenPort))
                && row.RemoteEndPoint.Equals(new IPEndPoint(IPAddress.Loopback, watchedPort)));
            if (present && !sawOpen)
            {
                await File.WriteAllTextAsync(gate + ".connected", "", token);
                sawOpen = true;
            }
            else if (!present && sawOpen)
            {
                await File.WriteAllTextAsync(gate + ".gone", "", token);
                watchedPort = 0;
            }
        }
        if (File.Exists(gate + ".decline")) return false;
        if (File.Exists(gate + ".accept")) return true;
        await Task.Delay(20, token);
    }
}
await using var receiver = new ReceiverServer(options, Confirm);
await receiver.StartAsync();
listenPort = receiver.Port;
Console.WriteLine($"{receiver.Port} {receiver.Fingerprint}");
await Console.In.ReadLineAsync();
return 0;
