using System.Net;
using MarcoDrop.Protocol;

internal static class TransferFileAccessChecks
{
    internal static async Task RunAsync(string source, string root)
    {
        var ip = IPAddress.IPv6Loopback;
        var incoming = Path.Combine(root, "file-access");
        var send = new TestAccess();
        var receive = new TestAccess();
        var commits = new List<TransferCommitEvent>();
        await using var server = new ReceiverServer(new ReceiverOptions("本机", incoming)
        {
            BindAddress = ip, FileAccessContext = receive, OnTransferCommitted = commits.Add
        }, (_, _) => Task.FromResult(true));
        await server.StartAsync();
        var endpoint = new IPEndPoint(ip, server.Port);
        Task<SendReceipt> Send() => AirDropSender.SendAsync(ip, endpoint, "发送端", [source], fileAccess: send);

        send.Deny = true;
        try { await Send(); throw new Exception("A denied source file was sent."); }
        catch (UnauthorizedAccessException) { }
        if (send.SyncCalls != 1 || receive.AsyncCalls != 0 || Directory.Exists(incoming))
            throw new Exception("Sender permission refusal must precede network transfer.");

        send.Deny = false;
        receive.Deny = true;
        bool refused = false;
        try { await Send(); }
        catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException) { refused = true; }
        if (!refused || receive.AsyncCalls != 1 || commits.Count != 0 || Directory.Exists(incoming))
            throw new Exception("Receiver permission refusal created a file or a receipt.");

        receive.Deny = false;
        Directory.CreateDirectory(incoming);
        var prior = Path.Combine(incoming, Path.GetFileName(source));
        await File.WriteAllTextAsync(prior, "older");
        await Send();
        if (receive.AsyncCalls != 2 || receive.SyncCalls != 0 || commits.Count != 1 ||
            commits[0].Files.Single().FullPath == prior || await File.ReadAllTextAsync(prior) != "older")
            throw new Exception("File authorization, commit evidence or preservation of old files failed.");
        var record = commits[0].Files.Single();
        await using var stored = File.OpenRead(record.FullPath);
        var storedHash = await System.Security.Cryptography.SHA256.HashDataAsync(stored);
        if (record.Bytes != stored.Length || record.Sha256 != Convert.ToHexString(storedHash))
            throw new Exception("The streaming receipt must match the committed file at its final, collision-free path.");
        Console.WriteLine("File access checks passed: denied source, denied inbox, receipt hashing and no overwrite.");
    }

    private sealed class TestAccess : TransferFileAccess
    {
        internal bool Deny;
        internal int SyncCalls, AsyncCalls;
        public override T Run<T>(Func<T> action)
        {
            Interlocked.Increment(ref SyncCalls);
            if (Deny) throw new UnauthorizedAccessException("Denied by the file access fixture.");
            return action();
        }
        public override Task<T> RunAsync<T>(Func<Task<T>> action)
        {
            Interlocked.Increment(ref AsyncCalls);
            if (Deny) throw new UnauthorizedAccessException("Denied by the file access fixture.");
            return action();
        }
    }
}
