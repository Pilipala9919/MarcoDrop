using System.IO;
using Microsoft.Win32;

namespace MarcoDrop.Desktop;

internal sealed record DesktopStartupOptions(
    bool Portable,
    bool WaitAx101,
    string? SessionId,
    string? SessionReceiptsPath,
    string[] SendPaths)
{
    internal static DesktopStartupOptions Current { get; private set; } =
        ParseInitial(Environment.GetCommandLineArgs().Skip(1).ToArray());

    internal static void SetCurrent(DesktopStartupOptions options) => Current = options;

    private static DesktopStartupOptions ParseInitial(string[] args)
    {
        try { return Parse(args); }
        catch { return new DesktopStartupOptions(args.Contains("--portable", StringComparer.Ordinal), false, null, null, []); }
    }

    internal static DesktopStartupOptions Parse(string[] args)
    {
        bool portable = false, waitAx101 = false, background = false, forwardDaily = false;
        string? sessionId = null, sessionReceipts = null;
        int i = 0;
        while (i < args.Length)
        {
            if (args[i] == "--portable") { portable = true; ++i; }
            else if (args[i] == "--background") { background = true; ++i; }
            else if (args[i] == "--forward-daily") { forwardDaily = true; ++i; }
            else if (args[i] == "--wait-ax101") { waitAx101 = true; ++i; }
            else if (args[i] == "--session-id")
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || args[i + 1].Length > 128 ||
                    args[i + 1].Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
                    throw new ArgumentException("无效的联调会话标识。");
                sessionId = args[i + 1];
                i += 2;
            }
            else if (args[i] == "--session-receipts")
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]) ||
                    !Path.IsPathFullyQualified(args[i + 1]))
                    throw new ArgumentException("请提供联调回执文件的完整路径。");
                sessionReceipts = Path.GetFullPath(args[i + 1]);
                i += 2;
            }
            else break;
        }
        if (forwardDaily && (portable || waitAx101 || background || sessionId != null || sessionReceipts != null))
            throw new ArgumentException("日用转交参数不能与启动模式混用。");
        if (i == args.Length)
            return new DesktopStartupOptions(portable, waitAx101, sessionId, sessionReceipts, []) { Background = background, ForwardDaily = forwardDaily };
        if (args[i] != "--send" || args.Length == i + 1)
            throw new ArgumentException("请选择要发送的本地文件。");
        return new DesktopStartupOptions(portable, waitAx101, sessionId, sessionReceipts,
            ShellFiles.Validate(args[(i + 1)..])) { Background = background, ForwardDaily = forwardDaily };
    }

    /// <summary>Start silently in the notification area (used by sign-in launch).</summary>
    internal bool Background { get; init; }
    internal bool ForwardDaily { get; init; }
}

/// <summary>Per-user "start at sign-in" registration, launching silently to the tray.</summary>
internal static class AutoStart
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "MarcoDrop";

    private static string Command()
    {
        string exe = Environment.ProcessPath ?? throw new IOException("找不到 MarcoDrop 的程序路径。");
        return $"\"{exe}\"{(DesktopStartupOptions.Current.Portable ? " --portable" : "")} --background";
    }

    internal static bool IsEnabled()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKey);
        return string.Equals(key?.GetValue(ValueName) as string, Command(), StringComparison.OrdinalIgnoreCase);
    }

    internal static void Set(bool enabled)
    {
        if (enabled && !DailyLauncher.CanRegister()) throw new InvalidOperationException("请从已安装的日用版本设置登录时启动。");
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled) key.SetValue(ValueName, Command());
        else if (string.Equals(key.GetValue(ValueName) as string, Command(), StringComparison.OrdinalIgnoreCase)) key.DeleteValue(ValueName, false);
    }
}

internal static class ShellFiles
{
    internal static string[] Parse(string[] args) => DesktopStartupOptions.Parse(args).SendPaths;

    internal static string[] Validate(string[] paths)
    {
        if (paths.Length is < 1 or > 64) throw new ArgumentException("一次可以选择 1 到 64 个文件。");
        var result = new List<string>(paths.Length);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string input in paths)
        {
            if (string.IsNullOrWhiteSpace(input) || !Path.IsPathFullyQualified(input))
                throw new ArgumentException("请选择具有完整路径的文件。");
            string path = Path.GetFullPath(input);
            if (!DailyUserFiles.Context.Run(() => File.Exists(path))) throw new FileNotFoundException($"找不到文件或无法访问“{DisplayText.Plain(path)}”。");
            if (seen.Add(path)) result.Add(path);
        }
        return result.ToArray();
    }
}

internal static class ExplorerIntegration
{
    private const string KeyPath = @"Software\Classes\*\shell\MarcoDrop.SendFile";
    private const string OwnerValue = "MarcoDropOwner";
    internal static bool Portable => DesktopStartupOptions.Current.Portable;
    internal static string CommandForStartup(string exe, string[] startupArgs) =>
        Command(exe, DesktopStartupOptions.Parse(startupArgs).Portable);

    private static string ApplicationPath()
    {
        string exe = Environment.ProcessPath ?? throw new IOException("找不到 MarcoDrop 的程序路径。");
        if (!Path.GetFileName(exe).Equals("MarcoDrop.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("请通过 MarcoDrop.exe 运行程序后再设置右键菜单。");
        return exe;
    }

    internal static string Command(string exe, bool portable) =>
        $"\"{exe}\"{(portable ? " --portable" : "")} --send \"%1\"";

    internal static bool IsInstalled()
    {
        using var key = Registry.CurrentUser.OpenSubKey(KeyPath);
        if (key is null) return false;
        string exe = ApplicationPath();
        using var command = key.OpenSubKey("command");
        return string.Equals(key.GetValue(OwnerValue) as string, exe, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(command?.GetValue(null) as string, Command(exe, Portable), StringComparison.OrdinalIgnoreCase);
    }

    internal static void SetInstalled(bool install)
    {
        string exe = ApplicationPath();
        if (install && !DailyLauncher.CanRegister()) throw new InvalidOperationException("请从已安装的日用版本添加右键菜单。");
        using (var existing = Registry.CurrentUser.OpenSubKey(KeyPath))
        {
            if (existing is not null && !string.Equals(existing.GetValue(OwnerValue) as string, exe, StringComparison.OrdinalIgnoreCase))
            {
                // An explicit install may update our exact previous shell verb across versioned installs.
                using var oldCommand = existing.OpenSubKey("command");
                var oldExe = existing.GetValue(OwnerValue) as string;
                string? cmd = oldCommand?.GetValue(null) as string;
                if (!install || oldExe == null || !Path.IsPathFullyQualified(oldExe) ||
                    !Path.GetFileName(oldExe).Equals("MarcoDrop.exe", StringComparison.OrdinalIgnoreCase) ||
                    !(string.Equals(cmd, Command(oldExe, true), StringComparison.OrdinalIgnoreCase) ||
                      string.Equals(cmd, Command(oldExe, false), StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException("该右键菜单由其他程序管理。");
            }
            if (!install && existing is null) return;
        }
        if (!install) { Registry.CurrentUser.DeleteSubKeyTree(KeyPath, false); return; }
        using var key = Registry.CurrentUser.CreateSubKey(KeyPath);
        key.SetValue(OwnerValue, exe);
        key.SetValue(null, "用 MarcoDrop 发送");
        key.SetValue("Icon", exe);
        key.SetValue("MultiSelectModel", "Single");
        using var command = key.CreateSubKey("command");
        command.SetValue(null, Command(exe, Portable));
    }
}
