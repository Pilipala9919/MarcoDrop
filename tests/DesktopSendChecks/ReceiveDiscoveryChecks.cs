using MarcoDrop.Desktop;

internal static class ReceiveDiscoveryChecks
{
    public static async Task RunAsync()
    {
        var session = new Ax101ReceiveSession();
        ulong current = 10;
        int starts = 0;
        session.SetRequested(true);

        async Task TryStart(Func<Task> register)
        {
            if (session.ObserveBinding(current))
                await session.StartAsync(current, () => current, () => { starts++; return register(); });
        }

        var pending = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var oldStart = TryStart(() => pending.Task);
        current = 11;
        pending.SetException(new IOException("Old interface disappeared during DNS-SD registration"));
        await ExpectFailure(oldStart);
        if (!session.Requested || starts != 1) throw new Exception("Registration error canceled receiver demand.");
        await TryStart(() => Task.CompletedTask);
        if (starts != 2) throw new Exception("Replacement binding was not advertised.");

        var late = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        current = 12;
        var replaced = TryStart(() => late.Task);
        current = 0;
        late.SetResult();
        await ExpectFailure(replaced);
        await TryStart(() => throw new Exception("Advertised without a binding."));

        current = 12;
        var rotatedPeer = TryStart(() => { current = 120; return Task.CompletedTask; });
        await rotatedPeer;
        if (!session.Requested || starts != 4) throw new Exception("Rotation to another non-zero peer broke active start.");

        current = 13;
        await ExpectFailure(TryStart(() => Task.FromException(new IOException("Persistent registration error"))));
        int attempts = starts;
        await TryStart(() => throw new Exception("Repeated a failed registration on the same binding."));
        if (!session.Requested || !session.FailedFor(current) || starts != attempts)
            throw new Exception("Persistent failure changed discovery intent.");
        current = 0;
        await TryStart(() => throw new Exception("Advertised after the interface disappeared."));
        current = 13;
        await TryStart(() => Task.CompletedTask);
        if (starts != attempts + 1) throw new Exception("Recreated interface with a reused token was blocked.");
        await ExpectFailure(TryStart(() => Task.FromException(new IOException("Registration unavailable"))));
        attempts = starts;
        current = 14;
        await TryStart(() => Task.CompletedTask);
        if (starts != attempts + 1) throw new Exception("A failed binding blocked a later peer.");

        await ExpectFailure(TryStart(() => Task.FromException(new IOException("Registration unavailable"))));
        session.SetRequested(false);
        session.SetRequested(true);
        await TryStart(() => Task.CompletedTask);
        if (starts != attempts + 3 || session.FailedFor(current)) throw new Exception("Explicit same-peer retry failed.");

        session.SetRequested(false);
        current = 15;
        await TryStart(() => throw new Exception("A stopped receiver advertised."));
        session.SetRequested(true);
        var stopping = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stopped = TryStart(() => stopping.Task);
        session.SetRequested(false);
        stopping.SetResult();
        await ExpectFailure(stopped);
        if (session.Requested || session.ObserveBinding(current)) throw new Exception("Late registration re-enabled a stopped receiver.");
        Console.WriteLine("PASS AX101 receiver registration failure, replacement, same-binding retry suppression and stop");
    }

    private static async Task ExpectFailure(Task start)
    {
        try { await start; }
        catch (IOException) { return; }
        throw new Exception("A stale or failed registration was accepted.");
    }
}
