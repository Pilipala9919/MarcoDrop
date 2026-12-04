using System.Net;
using System.Net.Sockets;

// Forward real TLS unchanged. A real receiver invokes DropBeforeReceipt after
// committing the file and before sending its /Upload response.
internal sealed class ReceiptLossRelay : IAsyncDisposable
{
    private readonly TcpListener listener = new(IPAddress.IPv6Loopback, 0);
    private readonly CancellationTokenSource stop = new();
    private TcpClient? currentTransfer;
    private Task? running;
    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    public void Start(int receiverPort)
    {
        listener.Start(2);
        running = ForwardAsync(receiverPort);
    }

    public void DropBeforeReceipt()
    {
        var peer = Volatile.Read(ref currentTransfer) ?? throw new InvalidOperationException("No live transfer");
        peer.Client.LingerState = new LingerOption(true, 0);
        peer.Dispose();
    }

    private async Task ForwardAsync(int destination)
    {
        for (int session = 0; session < 2; session++)
        {
            using var incoming = await listener.AcceptTcpClientAsync(stop.Token);
            using var backend = new TcpClient(AddressFamily.InterNetworkV6);
            await backend.ConnectAsync(IPAddress.IPv6Loopback, destination, stop.Token);
            if (session == 1) Volatile.Write(ref currentTransfer, incoming);
            var toServer = incoming.GetStream().CopyToAsync(backend.GetStream(), stop.Token);
            var toSender = backend.GetStream().CopyToAsync(incoming.GetStream(), stop.Token);
            await Task.WhenAny(toServer, toSender);
            incoming.Dispose();
            backend.Dispose();
            try { await Task.WhenAll(toServer, toSender); }
            catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException) { }
            Volatile.Write(ref currentTransfer, null);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync();
        listener.Stop();
        try { if (running != null) await running; }
        catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException) { }
        stop.Dispose();
    }
}
