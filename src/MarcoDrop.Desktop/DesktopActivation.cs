using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace MarcoDrop.Desktop;

// Explorer forwards file paths, never a recipient or an instruction to send.
// The owner process alone holds the radio and displays the recipient picker.
internal sealed class DesktopActivation : IDisposable
{
    private readonly string pipeName;
    private readonly Mutex instance;
    private readonly CancellationTokenSource stop = new();
    private Task server = Task.CompletedTask;
    private const int MaxMessage = 128 * 1024;

    internal DesktopActivation(bool portable, bool daily = false)
    {
        pipeName = ScopeName(portable, daily);
        instance = new Mutex(false, "Local\\" + pipeName, out bool owner);
        IsOwner = owner;
    }

    internal static string ScopeName(bool portable, bool daily)
    {
        using var account = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        var scope = portable ? Path.GetFullPath(AppContext.BaseDirectory).ToUpperInvariant() : daily ? "installed-daily" : "installed";
        var identity = $"{account.User!.Value}|{process.SessionId}|{scope}";
        return "MarcoDrop.Desktop." + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)))[..24];
    }

    internal bool IsOwner { get; }
    internal void Start(Func<string[], Task<bool>> show) => server = ServeAsync(show, stop.Token);

    internal Task<bool> ForwardAsync(string[] paths) => ForwardToAsync(pipeName, paths);

    internal static async Task<bool> TryForwardDailyAsync(string[] paths)
    {
        string name = ScopeName(portable: false, daily: true);
        try
        {
            if (!Mutex.TryOpenExisting("Local\\" + name, out var existing)) return false;
            using (existing) return await ForwardToAsync(name, paths).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or TimeoutException or OperationCanceledException)
        { return false; }
    }

    private static async Task<bool> ForwardToAsync(string name, string[] paths)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        byte[] message = JsonSerializer.SerializeToUtf8Bytes(paths);
        if (message.Length > MaxMessage) throw new ArgumentException("文件路径过长，请在主窗口选择文件。");
        await pipe.ConnectAsync(timeout.Token).ConfigureAwait(false);
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, message.Length);
        await pipe.WriteAsync(header, timeout.Token).ConfigureAwait(false);
        await pipe.WriteAsync(message, timeout.Token).ConfigureAwait(false);
        await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
        await pipe.ReadExactlyAsync(header.AsMemory(0, 1), timeout.Token).ConfigureAwait(false);
        return header[0] == 1;
    }

    private async Task ServeAsync(Func<string[], Task<bool>> show, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            using var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            try
            {
                await pipe.WaitForConnectionAsync(token).ConfigureAwait(false);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(6));
                byte[] header = new byte[4];
                await pipe.ReadExactlyAsync(header, timeout.Token).ConfigureAwait(false);
                int length = BinaryPrimitives.ReadInt32LittleEndian(header);
                if (length is < 2 or > MaxMessage) continue;
                byte[] message = new byte[length];
                await pipe.ReadExactlyAsync(message, timeout.Token).ConfigureAwait(false);
                string[] paths = JsonSerializer.Deserialize<string[]>(message) ?? throw new JsonException();
                if (paths.Length != 0) paths = ShellFiles.Validate(paths);
                bool accepted = await show(paths).ConfigureAwait(false);
                await pipe.WriteAsync(new byte[] { accepted ? (byte)1 : (byte)0 }, timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
            catch (Exception ex) when (ex is IOException or JsonException or ArgumentException or
                UnauthorizedAccessException or OperationCanceledException)
            { Trace.TraceInformation("MarcoDrop desktop activation: {0}", ex.Message); }
        }
    }

    public void Dispose()
    {
        stop.Cancel();
        _ = server.ContinueWith(_ =>
        {
            stop.Dispose();
            instance.Dispose();
        }, CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }
}
