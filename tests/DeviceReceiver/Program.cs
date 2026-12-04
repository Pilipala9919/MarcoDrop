using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using MarcoDrop.Discovery;
using MarcoDrop.Protocol;

internal sealed class DeviceReceiver(bool confirmWindow)
{
    private const string Usage = "DeviceReceiver --inbox <absolute directory> [--confirm-window] [--name <display name>] [--port 0] [--wait-seconds 240] [--active-seconds 600] | --probe";
    private string CommandList => confirmWindow ? "status | quit" : "status | accept | decline | quit";
    private static readonly JsonSerializerOptions Json = new() { Encoder = JavaScriptEncoder.Create(UnicodeRanges.All) };
    private readonly object sync = new();
    private readonly CancellationTokenSource stop = new();
    private TaskCompletionSource<bool>? decision;
    private volatile ReceiverEvidence? evidence;
    private string state = "STARTING";

    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        if (args is ["--help"] or ["-h"]) { Console.WriteLine(Usage); return 0; }
        if (args is ["--probe"])
        {
            var links = ExistingLink.Find();
            Emit("PROBE", new { eligible = links.Select(link => new { link.Name, link.Index, address = link.Address.ToString() }).ToArray() });
            return links.Count == 0 ? 2 : 0;
        }

        var settings = new Dictionary<string, string>(StringComparer.Ordinal);
        bool useWindow = false;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--confirm-window" && !useWindow) { useWindow = true; continue; }
            if (i + 1 >= args.Length || args[i] is not ("--inbox" or "--name" or "--port" or "--wait-seconds" or "--active-seconds")
                || args[i + 1] == "--confirm-window" || !settings.TryAdd(args[i], args[i + 1])) { Console.Error.WriteLine(Usage); return 1; }
            i++;
        }
        if (!settings.TryGetValue("--inbox", out var inbox) || !Path.IsPathFullyQualified(inbox)
            || !int.TryParse(settings.GetValueOrDefault("--port", "0"), out int port) || port is < 0 or > 65535
            || !int.TryParse(settings.GetValueOrDefault("--wait-seconds", "240"), out int wait) || wait is < 1 or > 3600
            || !int.TryParse(settings.GetValueOrDefault("--active-seconds", "600"), out int active) || active is < 1 or > 3600)
        { Console.Error.WriteLine(Usage); return 1; }
        var host = new DeviceReceiver(useWindow);
        try
        {
            return await host.RunAsync(Path.GetFullPath(inbox), settings.GetValueOrDefault("--name", Environment.MachineName + "-MarcoTest"), port, wait, active);
        }
        catch (OperationCanceledException) when (host.stop.IsCancellationRequested) { return 0; }
        catch (Exception error) { Emit("ERROR", new { error = error.Message }); return 1; }
        finally { host.stop.Cancel(); Emit("STOPPED", new { }); }
    }

    private async Task<int> RunAsync(string inbox, string name, int port, int waitSeconds, int activeSeconds)
    {
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
        SetState("WAITING", new { link = "awdl0", waitSeconds, name, commands = CommandList });
        _ = Task.Run(Commands);
        var watch = Stopwatch.StartNew();
        AwdlInterface? link;
        while ((link = ExistingLink.Find().FirstOrDefault()) == null)
        {
            if (watch.Elapsed >= TimeSpan.FromSeconds(waitSeconds))
            {
                SetState("TIMEOUT", new { reason = "No operational awdl0 with the Wintun driver and a preferred link-local IPv6 address." });
                return 2;
            }
            await Task.Delay(300, stop.Token);
        }

        SetState("LINK", new { link.Name, link.Index, address = link.Address.ToString() });
        string id = Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
        var options = new ReceiverOptions(name, inbox) { BindAddress = link.Address, Port = port };
        await using var server = new ReceiverServer(options, ConfirmAsync, message => Emit("PROTOCOL", new { message }),
            paths =>
            {
                foreach (string path in paths)
                {
                    var file = new FileInfo(path);
                    Emit("SAVED", new { file = file.Name, relativePath = Path.GetRelativePath(inbox, file.FullName), bytes = file.Length });
                }
            });
        evidence = server.Evidence;
        await server.StartAsync(stop.Token);
        using var shutdownServer = stop.Token.Register(() => { _ = server.DisposeAsync().AsTask(); });
        var monitor = MonitorAsync(link);
        try
        {
            SetState("REGISTERING", new { instance = id, link.Index, address = link.Address.ToString(), port = server.Port });
            await using var advertisement = await AirDropAdvertisement.StartScopedAsync(link, id, server.Port, ExistingLink.Find, stop.Token);
            stop.Token.ThrowIfCancellationRequested();
            SetState("READY", new { name, instance = id, adapter = link.Name, link.Index, address = link.Address.ToString(), port = server.Port, inbox, activeSeconds });
            await Task.Delay(TimeSpan.FromSeconds(activeSeconds), stop.Token);
            SetState("EXPIRED", new { activeSeconds });
            stop.Cancel();
        }
        finally
        {
            stop.Cancel();
            await monitor;
            await server.DisposeAsync();
            Emit("SUMMARY", server.Evidence.Snapshot());
        }
        return 0;
    }

    private async Task MonitorAsync(AwdlInterface link)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                await Task.Delay(350, stop.Token);
                if (ExistingLink.Find().Contains(link)) continue;
                SetState("LINK_LOST", new { link.Name, link.Index, address = link.Address.ToString() });
                stop.Cancel();
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception error) { SetState("LINK_CHECK_FAILED", new { error = error.Message }); stop.Cancel(); }
    }

    private async Task<bool> ConfirmAsync(TransferOffer offer, CancellationToken cancellationToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stop.Token);
        var current = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (sync)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (decision != null || stop.IsCancellationRequested) return false;
            decision = current;
            Emit("OFFER", new { sender = offer.SenderName, files = offer.FileNames, commands = confirmWindow ? "confirm-window (15s)" : "accept | decline" });
        }
        try
        {
            if (!confirmWindow) return await current.Task.WaitAsync(lifetime.Token) && !lifetime.IsCancellationRequested;
            var command = await OfferDialog.DecideAsync(offer, lifetime.Token);
            lock (sync)
            {
                if (lifetime.IsCancellationRequested) command = "canceled";
                bool accepted = command == "accept";
                current.TrySetResult(accepted);
                Emit("DECISION", new { command, applied = true, source = "window" });
                return accepted;
            }
        }
        finally { lock (sync) { decision = null; } }
    }

    private void Commands()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var command = Console.ReadLine()?.Trim().ToLowerInvariant();
                if (command is null or "quit")
                {
                    Emit("STOP_REQUESTED", new { reason = command == null ? "stdin closed" : "quit" });
                    stop.Cancel();
                    return;
                }
                lock (sync)
                {
                    if (command == "status") Emit("STATUS", new { state, offerPending = decision is { Task.IsCompleted: false }, evidence = evidence?.Snapshot() });
                    else if (command is "accept" or "decline")
                    {
                        bool applied = !confirmWindow && !stop.IsCancellationRequested && decision?.TrySetResult(command == "accept") == true;
                        Emit("DECISION", new { command, applied });
                    }
                    else Emit("COMMANDS", new { commands = CommandList });
                }
            }
        }
        catch (IOException error) { Emit("INPUT_CLOSED", new { error = error.Message }); stop.Cancel(); }
    }

    private void SetState(string next, object details)
    {
        lock (sync) { state = next; Emit(next, details); }
    }

    private static void Emit(string kind, object details) =>
        Console.WriteLine(JsonSerializer.Serialize(new { time = DateTimeOffset.Now, kind, details }, Json));
}
