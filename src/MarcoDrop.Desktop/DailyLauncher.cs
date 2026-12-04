using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MarcoDrop.Desktop;

internal sealed class DailyLauncher
{
    private readonly string root;
    private readonly string executable;
    private bool starting;
    private DailyLauncher(string root, string executable) => (this.root, this.executable) = (root, executable);

    internal static DailyLauncher? ForInstalledTray()
    {
        var options = DesktopStartupOptions.Current;
        if (options.Portable || options.SessionId != null || options.WaitAx101 || Environment.ProcessPath is not { } exe) return null;
        string root = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        return InstallationScript(root, exe) != null ? new(root, exe) : null;
    }

    internal static string? InstallationScript(string root, string exe)
    {
        if (!Path.IsPathFullyQualified(root) || !Path.IsPathFullyQualified(exe)) return null;
        string[] parts = Path.GetRelativePath(root, Path.GetFullPath(exe)).Split(Path.DirectorySeparatorChar);
        if (parts.Length != 4 || !parts[0].Equals("MarcoDrop", StringComparison.OrdinalIgnoreCase) ||
            !Regex.IsMatch(parts[1], @"\A[0-9]+\.[0-9]+\.[0-9]+-[0-9a-fA-F]{64}\z", RegexOptions.CultureInvariant) ||
            !parts[2].Equals("app", StringComparison.OrdinalIgnoreCase) ||
            !parts[3].Equals("MarcoDrop.exe", StringComparison.OrdinalIgnoreCase)) return null;
        return Path.Combine(root, parts[0], parts[1], "Run-MarcoDrop.ps1");
    }

    internal static bool CanRegister()
    {
        if (DesktopStartupOptions.Current.Portable || Environment.ProcessPath is not { } exe) return false;
        string root = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (InstallationScript(root, exe) == null) return false;
        try { new DailyLauncher(root, exe).VerifiedScript(); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return false; }
    }

    private static bool Protected(FileSystemInfo file)
    {
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        var sections = AccessControlSections.Owner | AccessControlSections.Access;
        FileSystemSecurity acl = file is DirectoryInfo dir ? dir.GetAccessControl(sections) : ((FileInfo)file).GetAccessControl(sections);
        if (new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl == null) return false;
        if (!Trusted(acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)) return false;
        const FileSystemRights change = FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | (FileSystemRights)0x50000000;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                (rule.FileSystemRights & change) != 0 && !Trusted(rule.IdentityReference as SecurityIdentifier)) return false;
        return true;
    }

    private static bool Trusted(SecurityIdentifier? sid) => sid != null &&
        (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"); // TrustedInstaller

    private string VerifiedScript()
    {
        string script = InstallationScript(root, executable) ?? throw new IOException("找不到已安装的无线启动器。");
        var product = new DirectoryInfo(Path.Combine(root, "MarcoDrop"));
        var version = new FileInfo(script).Directory!;
        var app = new FileInfo(executable).Directory!;
        if (!Protected(new DirectoryInfo(root)) || !Protected(product) || !Protected(version) || !Protected(app) ||
            !Protected(new FileInfo(executable)) || !Protected(new FileInfo(script)))
            throw new IOException("无线启动器的安装位置或权限未通过检查。请从完整日用包重新安装。");
        return script;
    }

    internal static ProcessStartInfo Command(string script, string[] paths)
    {
        string ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var start = new ProcessStartInfo(ps) { UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(script)! };
        foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script }) start.ArgumentList.Add(a);
        if (paths.Length == 0) return start;
        string[] files = ShellFiles.Validate(paths);
        if (files.Any(f => f.StartsWith(@"\\", StringComparison.Ordinal) || f.AsSpan(2).Contains(':')))
            throw new ArgumentException("开启无线会话时请选择本地文件。会话打开后可使用「选择文件」添加其他可访问位置的文件。");
        start.ArgumentList.Add(files.Length == 1 ? "-SendFile" : "-SendFilesBase64");
        start.ArgumentList.Add(files.Length == 1 ? files[0] : Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(files)));
        if (start.ArgumentList.Sum(a => a.Length + 3) > 32000)
            throw new ArgumentException("所选文件的路径总长度超过 Windows 启动参数限制。请先开启无线会话，再在会话中选择这些文件。");
        return start;
    }

    internal async Task<string> OpenAsync(string[] files)
    {
        if (starting) return "正在开启无线会话，请稍候。";
        starting = true;
        try
        {
            if (await DesktopActivation.TryForwardDailyAsync(files)) return "已切换到正在运行的无线会话。";
            var command = Command(VerifiedScript(), files);
            return await Task.Run(() => StartSession(command, Process.Start));
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or Win32Exception or UnauthorizedAccessException or System.Security.SecurityException)
        { return "无法开启无线会话。" + DisplayText.Plain(ex.Message); }
        finally { starting = false; }
    }

    internal static string StartSession(ProcessStartInfo command, Func<ProcessStartInfo, Process?> start)
    {
        try
        {
            using var process = start(command);
            return process != null ? "无线会话启动器已打开。请在无线会话窗口中选择接收设备。" : "无线启动器未打开，请重试。";
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return "已取消开启无线会话。所选文件仍在此窗口。"; }
    }
}
