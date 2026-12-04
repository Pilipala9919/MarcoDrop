using System.Diagnostics;
using System.IO;
using System.Security.Principal;

namespace MarcoDrop.Desktop;

internal static class ReceiptFileAction
{
    internal static bool RevealOnly(bool managed)
    {
        using var identity = WindowsIdentity.GetCurrent();
        return managed || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    internal static ProcessStartInfo OpenCommand(string path, bool revealOnly) =>
        revealOnly ? ExplorerCommand(path, select: true) : new ProcessStartInfo(path) { UseShellExecute = true };

    internal static ProcessStartInfo ExplorerCommand(string path, bool select)
    {
        if (!Path.IsPathFullyQualified(path) || path.Any(c => char.IsControl(c) || c == '"') ||
            path.StartsWith(@"\\.\", StringComparison.Ordinal) || path.StartsWith(@"\\?\", StringComparison.Ordinal))
            throw new ArgumentException("请选择文件系统中的绝对路径。");
        string full = Path.GetFullPath(path);
        string explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        var info = new ProcessStartInfo(explorer) { UseShellExecute = false };
        if (select) info.Arguments = $"/select,\"{full}\"";
        else info.ArgumentList.Add(full);
        return info;
    }
}
