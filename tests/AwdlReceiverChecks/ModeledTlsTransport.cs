using System.Net.Sockets;

// Forward only the bytes the opposite smoltcp socket recovered. Windows hosts
// the real TLS receiver on the loopback leg after the simulated AWDL link.
internal sealed class ModeledTlsTransport(TcpClient client, RadioFixture radio, int session) : Stream
{
    private readonly NetworkStream inner = client.GetStream();
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Flush() => inner.Flush();
    public override Task FlushAsync(CancellationToken token) => inner.FlushAsync(token);
    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset,count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset,count)).AsTask().GetAwaiter().GetResult();
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
    {
        if (buffer.Length == 0) return await inner.ReadAsync(buffer, token);
        byte[] scratch = new byte[Math.Min(buffer.Length, 1024)];
        int got = await inner.ReadAsync(scratch, token);
        if (got != 0) radio.Cross(session, false, scratch.AsMemory(0, got)).CopyTo(buffer);
        return got;
    }
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
    {
        while (!buffer.IsEmpty)
        {
            int n = Math.Min(buffer.Length, 1024);
            await inner.WriteAsync(radio.Cross(session, true, buffer[..n]), token);
            buffer = buffer[n..];
        }
    }
    protected override void Dispose(bool disposing)
    {
        if (disposing) { client.Dispose(); radio.Close(session); }
        base.Dispose(disposing);
    }
}
