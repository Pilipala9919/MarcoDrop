using System.Diagnostics;
using System.Globalization;

// Both IP endpoints live in this supervised memory-only helper. Its stdin accepts
// operations on just those sockets. It has no OS socket or adapter implementation.
internal sealed class TcpFixtureProcess : IDisposable
{
    private readonly Process child;
    public TcpFixtureProcess()
    {
        DirectoryInfo? project = new(AppContext.BaseDirectory);
        while (project != null && !File.Exists(Path.Combine(project.FullName, "smoltcp", "Cargo.toml"))) project = project.Parent;
        if (project == null) throw new DirectoryNotFoundException("Run the check from the AwdlReceiverChecks source project.");
        string target = Path.Combine(project.FullName, "bin", "smoltcp");
        var build = new ProcessStartInfo("cargo") { UseShellExecute = false, CreateNoWindow = true };
        foreach (string arg in new[] { "build","--quiet","--release","--locked","--manifest-path",
            Path.Combine(project.FullName,"smoltcp","Cargo.toml"),"--target-dir",target }) build.ArgumentList.Add(arg);
        using (var compiler = Process.Start(build)!)
        {
            compiler.WaitForExit();
            if (compiler.ExitCode != 0) throw new InvalidOperationException("Building the pinned TCP fixture failed.");
        }
        string exe = Path.Combine(target,"release","marcodrop-tcp-fixture" + (OperatingSystem.IsWindows()?".exe":""));
        child = Process.Start(new ProcessStartInfo(exe){ UseShellExecute=false, CreateNoWindow=true,
            RedirectStandardInput=true, RedirectStandardOutput=true })!;
    }
    public string Call(string command, int host, string? data = null)
    {
        child.StandardInput.WriteLine($"{command} {host} {data}");
        child.StandardInput.Flush();
        string reply = child.StandardOutput.ReadLine() ?? throw new EndOfStreamException("TCP fixture stopped.");
        if (reply == "invalid") throw new InvalidDataException($"TCP fixture rejected {command} for station {host}.");
        return reply;
    }
    public void Poll(long us)
    {
        string time = us.ToString(CultureInfo.InvariantCulture);
        Call("poll",1,time); Call("poll",2,time);
    }
    public byte[]? Read(string op, int id)
    {
        string hex = Call(op,id);
        return hex == "-" ? null : Convert.FromHexString(hex);
    }
    public void Dispose()
    {
        child.StandardInput.Close();
        if (!child.WaitForExit(2000)) { child.Kill(); child.WaitForExit(); }
        child.Dispose();
    }
}
