using System.Security.Cryptography;
using System.Security.Principal;
using MarcoDrop.Desktop;

internal static class DailyUserFilesChecks
{
    internal static async Task RunAsync(string fixturePath)
    {
        if (!DailyUserFiles.IsManaged(["--wait-ax101", "--session-id", "s", "--send", fixturePath]) ||
            !DailyUserFiles.IsManaged(["--forward-daily", "--send", fixturePath]) ||
            DailyUserFiles.IsManaged(["--portable", "--wait-ax101"]) ||
            DailyUserFiles.IsManaged(["--send", "--wait-ax101"]) || DailyUserFiles.IsManaged(["--background"]))
            throw new Exception("Incorrect daily file-access scope.");

        var access = new DailyUserFiles();
        try
        {
            access.Run(() => true);
        }
        catch (UnauthorizedAccessException ex)
        {
            // The general suite can run without a matching interactive shell. The
            // explicit strict check always reports this refusal as a failure.
            Console.WriteLine($"SKIP interactive file access ({ex.Message}). Use --strict-daily-files on a desktop.");
            return;
        }
        await VerifyTransferAsync(fixturePath, Path.GetDirectoryName(fixturePath)!, null, access);
    }

    internal static async Task VerifyTransferAsync(string sample, string inbox, byte[]? expectedHash, DailyUserFiles? access = null)
    {
        if (expectedHash is not null && expectedHash.Length != SHA256.HashSizeInBytes)
            throw new ArgumentException("Expected a 64-digit SHA-256 value.");
        access ??= new DailyUserFiles();
        using var caller = WindowsIdentity.GetCurrent();
        using var callerThread = WindowsIdentity.GetCurrent(ifImpersonating: true);
        bool callerAdmin = IsAdmin(caller);
        void VerifyOrdinary()
        {
            using var active = WindowsIdentity.GetCurrent();
            if (active.User != caller.User || IsAdmin(active))
                throw new InvalidOperationException("The file operation was not running as the ordinary calling user.");
        }
        void VerifyRestored()
        {
            using var restored = WindowsIdentity.GetCurrent();
            using var thread = WindowsIdentity.GetCurrent(ifImpersonating: true);
            if (restored.User != caller.User || IsAdmin(restored) != callerAdmin ||
                thread?.ImpersonationLevel != callerThread?.ImpersonationLevel)
                throw new InvalidOperationException("The original calling identity was not restored.");
        }

        var probe = Path.Combine(inbox, $".marcodrop-file-check-{Guid.NewGuid():N}.tmp");
        (long Bytes, byte[] Hash) result;
        try
        {
            access.Run(() =>
            {
                VerifyOrdinary();
                return File.GetAttributes(sample);
            });
            VerifyRestored();
            result = await access.RunAsync(async () =>
            {
                VerifyOrdinary();
                await Task.Yield();
                VerifyOrdinary();
                await using var source = new FileStream(sample, FileMode.Open, FileAccess.Read, FileShare.Read,
                    65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
                byte[] hash = await SHA256.HashDataAsync(source);
                VerifyOrdinary();
                if (expectedHash != null && !hash.AsSpan().SequenceEqual(expectedHash))
                    throw new InvalidDataException("The selected source file has a different SHA-256.");
                // CreateNew protects existing files. DeleteOnClose also cleans this
                // specific probe if a write, read or assertion throws.
                await using (var target = new FileStream(probe, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
                    4096, FileOptions.Asynchronous | FileOptions.DeleteOnClose))
                {
                    await target.WriteAsync(hash);
                    await target.FlushAsync();
                    target.Position = 0;
                    byte[] saved = new byte[hash.Length];
                    await target.ReadExactlyAsync(saved);
                    VerifyOrdinary();
                    if (!saved.AsSpan().SequenceEqual(hash))
                        throw new InvalidDataException("Could not read back the inbox probe bytes.");
                }
                if (File.Exists(probe)) throw new IOException("The private inbox probe was not removed.");
                return (source.Length, hash);
            });
        }
        finally { VerifyRestored(); }
        Console.WriteLine($"PASS daily files: callerAdmin={callerAdmin}, ordinary read {result.Bytes} bytes, " +
            $"SHA256={Convert.ToHexString(result.Hash)}, inbox write/read/delete, original caller restored.");
    }

    private static bool IsAdmin(WindowsIdentity identity) =>
        new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
}
