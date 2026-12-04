// SPDX-License-Identifier: GPL-3.0-only
using System.Runtime.InteropServices;

// Test-only host for the real C wire codec and bounded queues. The native
// file is the explicit user-mode replay model built from this source tree.
internal sealed class NativePeerPort : IDisposable
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint Open([In] byte[] local, [In] byte[] peer);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void Close(nint context);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SetStage(nint context, uint mode);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Io(nint context, uint function, [In] byte[]? input, uint inputBytes,
        [Out] byte[]? output, uint outputBytes, out uint returned);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Exchange(nint context, int fromPeer, [In, Out] byte[] packet, uint size);

    private readonly object sync = new();
    private readonly Io io;
    private readonly Close close;
    private readonly Exchange exchange;
    private readonly SetStage stage;
    private nint module, context;

    internal NativePeerPort(string path, byte[] local, byte[] peer)
    {
        if (local.Length != 6 || peer.Length != 6) throw new ArgumentException("Expected two six-byte stations.");
        module = NativeLibrary.Load(Path.GetFullPath(path));
        try
        {
            close = Export<Close>("marco_port_test_close");
            io = Export<Io>("marco_port_test_io");
            stage = Export<SetStage>("marco_port_test_stage");
            exchange = Export<Exchange>("marco_port_test_radio");
            context = Export<Open>("marco_port_test_open")(local, peer);
            if (context == 0) throw new InvalidDataException("Model could not select the proposed peer.");
        }
        catch { NativeLibrary.Free(module); throw; }
    }

    private T Export<T>(string name) where T : Delegate =>
        Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(module, name));

    public int Call(uint code, byte[]? input, int inputBytes, byte[]? output, int capacity, out int returned)
    {
        if ((uint)inputBytes > (input?.Length ?? 0) || (uint)capacity > (output?.Length ?? 0))
            throw new ArgumentOutOfRangeException(nameof(capacity));
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(context == 0, this);
            if (code is not (0x0022a02c or 0x0022a030 or 0x0022a034 or 0x0022a038 or 0x0022a03c)) { returned = 0; return 1; }
            int result = io(context, (code >> 2) & 0xfff, input, (uint)inputBytes, output, (uint)capacity, out var n);
            returned = checked((int)n);
            return result switch { 0 => 0, 1 => 87, 2 => 21, 3 => 170, 4 => 122, _ => throw new InvalidDataException("Unknown model status.") };
        }
    }

    public bool Stage(uint mode)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(context == 0, this);
            return stage(context, mode) != 0;
        }
    }

    public int Radio(bool fromPeer, byte[] datagram, int size)
    {
        if ((uint)size > datagram.Length) throw new ArgumentOutOfRangeException(nameof(size));
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(context == 0, this);
            return exchange(context, fromPeer ? 1 : 0, datagram, (uint)size);
        }
    }

    public void Dispose()
    {
        lock (sync)
        {
            if (context == 0) return;
            close(context);
            context = 0;
            NativeLibrary.Free(module); module = 0;
        }
    }
}
