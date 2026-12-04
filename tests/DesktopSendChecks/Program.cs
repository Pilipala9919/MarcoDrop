using MarcoDrop.Desktop;

if (args.Length != 0)
{
    if (args.Length is < 3 or > 4 || args[0] != "--strict-daily-files")
    {
        Console.Error.WriteLine("Usage: DesktopSendChecks --strict-daily-files <sample-file> <existing-inbox> [expected-sha256]");
        Environment.ExitCode = 2;
        return;
    }
    try
    {
        await DailyUserFilesChecks.VerifyTransferAsync(Path.GetFullPath(args[1]), Path.GetFullPath(args[2]),
            args.Length == 4 ? Convert.FromHexString(args[3]) : null);
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"FAIL strict daily file access: {ex}");
        if (ex.GetBaseException() is System.ComponentModel.Win32Exception native)
            Console.Error.WriteLine($"Win32 error code: {native.NativeErrorCode}");
        Environment.ExitCode = 1;
    }
    return;
}

await ReceiveDiscoveryChecks.RunAsync();

static void Check(bool value, string detail)
{
    if (!value) throw new InvalidOperationException(detail);
}

static void Invalid(Action read, string detail)
{
    try { read(); } catch (Exception ex) when (ex is ArgumentException or FileNotFoundException) { return; }
    throw new InvalidOperationException(detail);
}

var folder = Directory.CreateTempSubdirectory("marcodrop-send-");
var file = Path.Combine(folder.FullName, "测试 图片 & (1).jpg");
try
{
    File.WriteAllText(file, "local test");
    await DailyUserFilesChecks.RunAsync(file);
    var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    var version = "1.0.1-" + new string('a', 64);
    var install = Path.Combine(programFiles, "MarcoDrop", version);
    var exe = Path.Combine(install, "app", "MarcoDrop.exe");
    var script = Path.Combine(install, "Run-MarcoDrop.ps1");
    Check(DailyLauncher.InstallationScript(programFiles, exe) == script &&
        DailyLauncher.InstallationScript(programFiles, Path.Combine(folder.FullName, "MarcoDrop.exe")) == null &&
        DailyLauncher.InstallationScript(programFiles, Path.Combine(install, "extra", "app", "MarcoDrop.exe")) == null,
        "only exact protected installation layout can provide the elevation entry");
    var cold = DailyLauncher.Command(script, [file]);
    Check(cold.Verb == "runas" && Path.IsPathFullyQualified(cold.FileName) &&
        cold.ArgumentList.TakeLast(4).SequenceEqual(new[] { "-File", script, "-SendFile", file }), "cold handoff keeps path as one argument");
    Check(DailyLauncher.StartSession(cold, _ => throw new System.ComponentModel.Win32Exception(1223)).Contains("已取消") &&
        cold.ArgumentList[^1] == file && !DailyLauncher.CanRegister(), "cancelled elevation keeps paths and development copies cannot register");
    string secondFile = Path.Combine(folder.FullName, "second.txt");
    File.WriteAllText(secondFile, "next");
    try
    {
        var multi = DailyLauncher.Command(script, [file, secondFile]);
        Check(multi.ArgumentList[^2] == "-SendFilesBase64" && System.Text.Json.JsonSerializer.Deserialize<string[]>(
            Convert.FromBase64String(multi.ArgumentList[^1]))!.SequenceEqual(new[] { file, secondFile }), "cold multi-file handoff");
    }
    finally { File.Delete(secondFile); }
    var relay = DesktopStartupOptions.Parse(["--forward-daily", "--send", file]);
    Check(relay.ForwardDaily && relay.SendPaths.Single() == file, "forward-only handoff selects existing managed session");
    Invalid(() => DesktopStartupOptions.Parse(["--forward-daily", "--background"]), "forward-only may never start a background UI");
    Check(DesktopActivation.ScopeName(false, true) != DesktopActivation.ScopeName(false, false) &&
        DesktopActivation.ScopeName(true, true) == DesktopActivation.ScopeName(true, false), "idle tray cannot block managed startup");
    var untrusted = Path.Combine(folder.FullName, "untrusted & (1).cmd");
    var reveal = ReceiptFileAction.OpenCommand(untrusted, ReceiptFileAction.RevealOnly(managed: true));
    Check(!reveal.UseShellExecute && Path.IsPathFullyQualified(reveal.FileName) &&
        Path.GetFileName(reveal.FileName).Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) &&
        reveal.Arguments == $"/select,\"{untrusted}\"", "managed history and double-click only select the file in Explorer");
    Invalid(() => ReceiptFileAction.ExplorerCommand("shell:AppsFolder", true), "history cannot pass a shell target");
    Check(ReceiptFileAction.OpenCommand(file, false).UseShellExecute, "ordinary unelevated history retains normal open");
    var old = new WorkspaceState { SaveDirectory = folder.FullName, History = [new Receipt(file, DateTimeOffset.UtcNow, 10)] };
    var latest = new WorkspaceState { SaveDirectory = Path.GetTempPath(), History = [new Receipt(file, DateTimeOffset.UtcNow.AddMinutes(1), 11)] };
    old.MergeForSave(latest, folderChanged: false);
    Check(old.SaveDirectory == latest.SaveDirectory && old.History.Count == 2 && old.History[0] == latest.History[0], "separate tray cannot overwrite a managed receipt or folder change");
    old.SaveDirectory = folder.FullName;
    old.MergeForSave(latest, folderChanged: true);
    Check(old.SaveDirectory == folder.FullName && old.History.Count == 2, "explicit folder update preserves distinct history");
    Check(ShellFiles.Parse(["--portable"]).Length == 0, "portable startup");
    Check(ShellFiles.Parse(["--portable", "--send", file, file]).SequenceEqual([file]), "deduplication");
    Invalid(() => ShellFiles.Parse(["--send"]), "empty send");
    Invalid(() => ShellFiles.Parse(["--send", folder.FullName]), "directory");
    Invalid(() => ShellFiles.Parse(["--send", "relative.txt"]), "relative path");
    Invalid(() => ShellFiles.Parse(["--send", Path.Combine(folder.FullName, "missing")]), "missing file");
    Invalid(() => ShellFiles.Parse(["--send", .. Enumerable.Repeat(file, 65)]), "too many paths");
    Check(ExplorerIntegration.Command(@"C:\带 空格\MarcoDrop.exe", true) ==
        "\"C:\\带 空格\\MarcoDrop.exe\" --portable --send \"%1\"", "quoted shell command");
    Check(ExplorerIntegration.CommandForStartup(@"C:\带 空格\MarcoDrop.exe", ["--portable", "--wait-ax101"]) ==
        "\"C:\\带 空格\\MarcoDrop.exe\" --portable --send \"%1\"", "portable before wait-ax101");
    Check(ExplorerIntegration.CommandForStartup(@"C:\带 空格\MarcoDrop.exe", ["--wait-ax101", "--portable"]) ==
        "\"C:\\带 空格\\MarcoDrop.exe\" --portable --send \"%1\"", "wait-ax101 before portable");
    string receiptPath = Path.Combine(folder.FullName, "receipts.jsonl");
    var optReordered = DesktopStartupOptions.Parse(
        ["--wait-ax101", "--session-id", "sess_01", "--portable", "--session-receipts", receiptPath, "--send", file]);
    Check(optReordered.Portable && optReordered.WaitAx101 && optReordered.SessionId == "sess_01" &&
        optReordered.SessionReceiptsPath == Path.GetFullPath(receiptPath) &&
        optReordered.SendPaths.SequenceEqual([file]), "startup options order-independent");
    DesktopStartupOptions.SetCurrent(DesktopStartupOptions.Parse(["--wait-ax101", "--portable"]));
    Check(ExplorerIntegration.Portable && WorkspaceState.SettingsPath.EndsWith(
        Path.Combine("data", "workspace.json"), StringComparison.OrdinalIgnoreCase),
        "shared portable workspace across ExplorerIntegration and WorkspaceState");
    Invalid(() => DesktopStartupOptions.Parse(["--session-id", "bad space"]), "invalid session id");
    Invalid(() => DesktopStartupOptions.Parse(["--session-receipts", "relative.jsonl"]), "relative receipts path");

    // Portable scope is private to this test's build directory. No shell
    // registration, device discovery or real transfer takes place.
    using var first = new DesktopActivation(true);
    Check(first.IsOwner, "isolated instance already open");
    using var second = new DesktopActivation(true);
    Check(!second.IsOwner, "child unexpectedly claimed owner");
    List<string[]> activations = [];
    first.Start(paths =>
    {
        activations.Add(paths);
        return Task.FromResult(activations.Count != 2);
    });
    Check(await second.ForwardAsync([file]), "handoff rejected");
    Check(!await second.ForwardAsync([file]), "busy state not relayed");
    Check(await second.ForwardAsync([]), "activation without files rejected");
    Check(activations.Count == 3 && activations[0].SequenceEqual([file]) && activations[2].Length == 0,
        "paths or activation count changed");
    Console.WriteLine("PASS Explorer command quoting, file validation, per-instance activation, IPC busy response");
}
finally
{
    File.Delete(file);
    folder.Delete();
}
