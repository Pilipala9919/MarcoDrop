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

        using var process = WindowsIdentity.GetCurrent();
        var access = new DailyUserFiles();
        bool entered = false;
        try
        {
            await access.RunAsync(async () =>
            {
                entered = true;
                VerifyCurrent(process.User!);
                await Task.Yield();
                VerifyCurrent(process.User!);
                return File.ReadAllText(fixturePath);
            });
        }
        catch (UnauthorizedAccessException ex) when (!entered)
        {
            // Headless hosts and accounts without a matching filtered desktop
            // must reject the operation before running any user-file callback.
            Console.WriteLine($"Daily token unavailable; refusal before callback verified: {ex.Message}");
            return;
        }
        using var restored = WindowsIdentity.GetCurrent();
        if (restored.User != process.User || new WindowsPrincipal(restored).IsInRole(WindowsBuiltInRole.Administrator)
            != new WindowsPrincipal(process).IsInRole(WindowsBuiltInRole.Administrator))
            throw new Exception("The calling identity did not resume after user file access.");
        Console.WriteLine("Daily file token matched the interactive account without admin rights before and after await.");
    }

    private static void VerifyCurrent(SecurityIdentifier user)
    {
        using var active = WindowsIdentity.GetCurrent(ifImpersonating: true);
        if (active == null || active.User != user || new WindowsPrincipal(active).IsInRole(WindowsBuiltInRole.Administrator))
            throw new Exception("The user file callback did not retain the ordinary impersonation token.");
    }
}
