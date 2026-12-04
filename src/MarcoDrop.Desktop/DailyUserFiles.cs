using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using MarcoDrop.Protocol;
using Microsoft.Win32.SafeHandles;

namespace MarcoDrop.Desktop;

internal sealed class DailyUserFiles : TransferFileAccess
{
    // Read the immutable startup switches here. Parsing desktop activation already
    // validates user paths and must not recursively initialize DesktopStartupOptions.
    internal static TransferFileAccess Context { get; } = IsManaged(Environment.GetCommandLineArgs().Skip(1))
        ? new DailyUserFiles() : CurrentProcess;

    internal static bool IsManaged(IEnumerable<string> arguments)
    {
        var switches = arguments.TakeWhile(a => a != "--send").ToArray();
        return !switches.Contains("--portable") &&
            (switches.Contains("--wait-ax101") || switches.Contains("--forward-daily"));
    }

    private readonly Lazy<SafeAccessTokenHandle> user = new(OpenUserToken);
    public override T Run<T>(Func<T> action) => WindowsIdentity.RunImpersonated(user.Value, action);
    public override Task<T> RunAsync<T>(Func<Task<T>> action) =>
        WindowsIdentity.RunImpersonatedAsync(user.Value, action);

    // Native TokenElevationType: Default=1, Full=2, Limited=3.
    // Obtain the desktop shell's ordinary token; also verify SID and terminal
    // session against the elevated account. Reject over-the-shoulder credentials.
    private static SafeAccessTokenHandle OpenUserToken()
    {
        try
        {
            using var current = WindowsIdentity.GetCurrent();
            var shellWindow = GetShellWindow();
            if (shellWindow == IntPtr.Zero || GetWindowThreadProcessId(shellWindow, out uint pid) == 0)
                throw new UnauthorizedAccessException("找不到当前登录用户的资源管理器。");
            using var process = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            if (process.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!OpenProcessToken(process, 0x0002 | 0x0008, out var shell)) // TOKEN_DUPLICATE | TOKEN_QUERY
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using (shell)
            using (var desktop = new WindowsIdentity(shell.DangerousGetHandle()))
            {
                int session = IntInfo(current.AccessToken, 12); // TokenSessionId
                if (session == 0 || IntInfo(shell, 12) != session || current.User == null ||
                    current.User != desktop.User || IntInfo(shell, 20) != 0 || Admin(desktop))
                    throw new UnauthorizedAccessException("无线会话与普通权限桌面的登录用户不一致。");
                // A managed process launched without elevation uses the verified
                // same desktop identity. An elevated process requires its filtered UAC token.
                if (IntInfo(current.AccessToken, 20) == 0 && !Admin(current))
                    return DuplicateForFiles(shell);
                if (IntInfo(current.AccessToken, 18) != 2 ||
                    !GetTokenInformation(current.AccessToken, 19, out IntPtr linkedPointer, IntPtr.Size, out _))
                    throw new UnauthorizedAccessException("无法取得普通用户的 UAC 令牌。");
                using var linked = new SafeAccessTokenHandle(linkedPointer);
                using var filtered = new WindowsIdentity(linked.DangerousGetHandle());
                if (IntInfo(linked, 18) != 3 || IntInfo(linked, 20) != 0 || IntInfo(linked, 12) != session ||
                    filtered.User != desktop.User || Admin(filtered))
                    throw new UnauthorizedAccessException("普通用户令牌的权限或会话未通过检查。");
                // A linked token can lack duplicate access (5), or Windows can
                // return an identification-level token that cannot be promoted to
                // SecurityImpersonation (1346). Use the verified limited shell
                // token only for these two failures of the linked-token duplicate.
                try { return DuplicateForFiles(linked); }
                catch (Win32Exception ex) when ((ex.NativeErrorCode is 5 or 1346) && IntInfo(shell, 18) == 3)
                { return DuplicateForFiles(shell); }
            }
        }
        catch (Win32Exception ex) { throw new UnauthorizedAccessException("无法使用普通用户权限访问文件。", ex); }
    }

    private static bool Admin(WindowsIdentity identity) =>
        new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);

    private static int IntInfo(SafeAccessTokenHandle token, int infoClass)
    {
        if (!GetTokenInformation(token, infoClass, out int value, sizeof(int), out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return value;
    }

    private static SafeAccessTokenHandle DuplicateForFiles(SafeAccessTokenHandle token)
    {
        // SecurityImpersonation, TokenImpersonation. Never fall back to process credentials.
        if (!DuplicateTokenEx(token, 0x0004 | 0x0008 | 0x0002, IntPtr.Zero, 2, 2, out var copy))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return copy;
    }

    [DllImport("user32.dll")] private static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint rights, bool inherit, uint pid);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(SafeProcessHandle process,
        uint rights, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeAccessTokenHandle token,
        int infoClass, out int value, int length, out int written);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(SafeAccessTokenHandle token,
        int infoClass, out IntPtr value, int length, out int written);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool DuplicateTokenEx(SafeAccessTokenHandle token,
        uint rights, IntPtr security, int level, int type, out SafeAccessTokenHandle copy);
}
