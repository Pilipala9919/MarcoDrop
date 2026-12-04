// SPDX-License-Identifier: GPL-3.0-only
using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace MarcoDrop.Discovery;

internal enum Ax101LinkStage : uint { Proven = 1, Bootstrap = 2 }
internal sealed record Ax101Binding(ulong Token, ulong Local, ulong Peer, Ax101LinkStage Stage = Ax101LinkStage.Proven)
{
    internal bool CanContinue(Ax101Binding previous) => Token == previous.Token && Local == previous.Local &&
        Peer == previous.Peer && (Stage == previous.Stage || previous.Stage == Ax101LinkStage.Bootstrap && Stage == Ax101LinkStage.Proven);
}

internal interface IAx101IpDevice
{
    Ax101Binding? ReadBinding();
    int ReadPacket(ulong token, byte[] destination);
    bool WritePacket(ulong token, ReadOnlySpan<byte> packet);
    bool WriteBufferedPacket(ulong token, byte[] buffer, int length) =>
        WritePacket(token, buffer.AsSpan(Ax101IpDevice.TokenHeaderBytes, length));
    ulong SelectOutbound(ulong token, ushort local, ushort remote) => throw new NotSupportedException();
    void ReleaseOutbound(ulong token, ulong selection) => throw new NotSupportedException();
}

// The kernel returns an error before touching a FIFO if its lease or peer changed.
internal sealed class Ax101BindingLostException : IOException { }

internal delegate int Ax101PortCall(uint code, byte[]? input, int inputBytes, byte[]? output, int capacity, out int returned);

internal sealed class Ax101IpDevice(Ax101PortCall call) : IAx101IpDevice
{
    internal const int Mtu = 1500;
    internal const int TokenHeaderBytes = 12;
    internal const uint QueryBinding = 0x0022a02c, DequeueIpv6 = 0x0022a030, EnqueueIpv6 = 0x0022a034;
    internal const uint OpenOutbound = 0x0022a038, CloseOutbound = 0x0022a03c;
    private readonly byte[] descriptor = new byte[32], readToken = new byte[12], envelope = new byte[12 + Mtu];

    internal Ax101IpDevice(SafeFileHandle handle) : this((uint code, byte[]? input, int inputSize,
        byte[]? output, int outputSize, out int length) =>
        DeviceIoControl(handle, code, input, inputSize, output, outputSize, out length, 0) ? 0 : Marshal.GetLastPInvokeError()) { }

    internal static Ax101Binding? DecodeBinding(ReadOnlySpan<byte> wire)
    {
        if (wire.IsEmpty) return null;
        if (wire.Length != 32 || BinaryPrimitives.ReadUInt32LittleEndian(wire) != 1 ||
            BinaryPrimitives.ReadUInt32LittleEndian(wire[4..]) is not (1 or 2) ||
            BinaryPrimitives.ReadUInt32LittleEndian(wire[28..]) != 0)
            throw new InvalidDataException("AX101 驱动和桌面应用的链路记录不兼容。");
        ulong token = BinaryPrimitives.ReadUInt64LittleEndian(wire[8..]);
        static ulong Mac(ReadOnlySpan<byte> bytes) =>
            ((ulong)BinaryPrimitives.ReadUInt16BigEndian(bytes) << 32) | BinaryPrimitives.ReadUInt32BigEndian(bytes[2..]);
        ulong local = Mac(wire[16..]), peer = Mac(wire[22..]);
        if (token == 0 || local == 0 || peer == 0 || local == peer || ((wire[16] | wire[22]) & 1) != 0)
            throw new InvalidDataException("AX101 驱动返回的对端信息无效。");
        return new(token, local, peer, (Ax101LinkStage)wire[4]);
    }

    internal static void WriteToken(Span<byte> header, ulong token)
    {
        if (token == 0) throw new ArgumentOutOfRangeException(nameof(token));
        BinaryPrimitives.WriteUInt32LittleEndian(header, 1);
        BinaryPrimitives.WriteUInt64LittleEndian(header[4..], token);
    }

    public Ax101Binding? ReadBinding()
    {
        int error = call(QueryBinding, null, 0, descriptor, descriptor.Length, out int length);
        if (error != 0) throw Failure(error);
        if ((uint)length > descriptor.Length) throw new InvalidDataException("Invalid AX101 binding length.");
        return DecodeBinding(descriptor.AsSpan(0, length));
    }

    public int ReadPacket(ulong token, byte[] destination)
    {
        if (destination.Length != Mtu) throw new ArgumentException("Expected one MTU buffer.", nameof(destination));
        WriteToken(readToken, token);
        int error = call(DequeueIpv6, readToken, readToken.Length, destination, Mtu, out int length);
        if (error != 0) throw Failure(error);
        if (length != 0 && length is < 40 or > Mtu) throw new InvalidDataException("Invalid AX101 IPv6 length.");
        return length;
    }

    public bool WritePacket(ulong token, ReadOnlySpan<byte> packet)
    {
        if (packet.Length is < 40 or > Mtu) throw new InvalidDataException("Invalid outbound AX101 IPv6 length.");
        packet.CopyTo(envelope.AsSpan(TokenHeaderBytes));
        return WriteBufferedPacket(token, envelope, packet.Length);
    }

    // The pump reserves the IOCTL header before reading a packet from Wintun.
    // A busy reply leaves its payload in place for the next attempt.
    public bool WriteBufferedPacket(ulong token, byte[] buffer, int length)
    {
        if (length is < 40 or > Mtu || buffer.Length - TokenHeaderBytes < length)
            throw new InvalidDataException("Invalid outbound AX101 IPv6 length.");
        WriteToken(buffer, token);
        int error = call(EnqueueIpv6, buffer, TokenHeaderBytes + length, null, 0, out int returned);
        if (error != 0)
        {
            if (error is 170 or 549 or 1237) return false; // ERROR_BUSY / ERROR_REQUEST_NOT_ACCEPTED / ERROR_RETRY: packet was not consumed
            throw Failure(error);
        }
        if (returned != 0) throw new InvalidDataException("Invalid AX101 transmit result.");
        return true;
    }

    public ulong SelectOutbound(ulong token, ushort local, ushort remote)
    {
        if (local < 1024 || local == AwdlInterfaces.Ax101ReceiverPort || remote == 0)
            throw new ArgumentOutOfRangeException(nameof(local));
        byte[] input = new byte[16], output = new byte[8];
        WriteToken(input, token);
        BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(12), local);
        BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(14), remote);
        int error = call(OpenOutbound, input, input.Length, output, output.Length, out int length);
        if (error != 0) throw Failure(error);
        ulong selected = BinaryPrimitives.ReadUInt64LittleEndian(output);
        if (length != 8 || selected == 0) throw new InvalidDataException("AX101 未返回有效的发送会话。");
        return selected;
    }

    public void ReleaseOutbound(ulong token, ulong selection)
    {
        byte[] input = new byte[20];
        WriteToken(input, token);
        BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(12), selection);
        int error = call(CloseOutbound, input, input.Length, null, 0, out int length);
        if (error != 0) throw Failure(error);
        if (length != 0) throw new InvalidDataException("AX101 发送会话关闭响应异常。");
    }

    private static Exception Failure(int error) => error switch
    {
        6 or 21 or 433 or 995 or 1167 => new Ax101BindingLostException(),
        1 or 50 => new InvalidDataException("当前 AX101 驱动不支持此版本的 IPv6 接口。"),
        _ => new Win32Exception(error)
    };

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, [In] byte[]? input, int inputSize,
        [Out] byte[]? output, int outputSize, out int returned, nint overlapped);
}
