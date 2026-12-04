using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace MarcoDrop.Protocol;

internal sealed class WireFault(int status, string message) : Exception(message)
{
    internal int Status { get; } = status;
}

// AirDrop can omit Host even on HTTP/1.1. This listener serves exactly three
// origin-form POST routes; it never forwards requests to another server.
internal sealed class WireReader(Stream transport, Socket? socket = null)
{
    private readonly byte[] buffer = new byte[65536];
    private int pos, end;
    internal bool HasBufferedBytes => pos < end;

    internal bool HasBufferedOrSocketData(int pollMs)
    {
        if (pos < end) return true;
        if (socket is null) return false;
        try
        {
            return socket.Available > 0 ||
                (pollMs > 0 && socket.Poll(pollMs * 1000, SelectMode.SelectRead) && socket.Available > 0);
        }
        catch (ObjectDisposedException) { return false; }
        catch (SocketException) { return false; }
    }

    private async ValueTask<int> FillAsync(CancellationToken token)
    {
        if (pos < end) return end - pos;
        pos = 0;
        end = await transport.ReadAsync(buffer, token);
        return end;
    }

    // Peek without consuming: the first byte may already be in the buffer from a previous read.
    internal async ValueTask<bool> WaitForRequestAsync(CancellationToken token) =>
        await FillAsync(token) != 0;

    internal async ValueTask<int> ReadSomeAsync(Memory<byte> destination, CancellationToken token)
    {
        if (pos == end) return await transport.ReadAsync(destination, token);
        var count = Math.Min(destination.Length, end - pos);
        buffer.AsMemory(pos, count).CopyTo(destination);
        pos += count;
        return count;
    }

    internal async ValueTask<string> LineAsync(int limit, CancellationToken token)
    {
        var bytes = new List<byte>(80);
        while (await FillAsync(token) != 0)
        {
            var b = buffer[pos++];
            if (b == '\r')
            {
                if (await FillAsync(token) == 0 || buffer[pos++] != '\n')
                    throw new WireFault(400, "Invalid HTTP line ending");
                return Encoding.ASCII.GetString(bytes.ToArray());
            }
            if (b < 32 && b != '\t' || b > 126 || bytes.Count >= limit)
                throw new WireFault(400, "Invalid or excessive HTTP header");
            bytes.Add(b);
        }
        throw new EndOfStreamException();
    }

    internal async Task<WireRequest> RequestAsync(long uploadLimit, CancellationToken token)
    {
        var request = (await LineAsync(128, token)).Split(' ');
        if (request.Length != 3 || request[2] != "HTTP/1.1")
            throw new WireFault(400, "Expected HTTP/1.1");
        var method = request[0];
        var route = request[1];
        if (string.IsNullOrEmpty(route) || route[0] != '/')
            throw new WireFault(400, "Invalid request target");
        if (method is not ("POST" or "GET" or "HEAD"))
            throw new WireFault(405, "Expected POST");
        if (method == "POST" && route is not ("/Discover" or "/Ask" or "/Upload"))
            throw new WireFault(404, "Unknown route");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var total = 0;
        while (true)
        {
            var line = await LineAsync(4096, token);
            if (line.Length == 0) break;
            total += line.Length + 2;
            var split = line.IndexOf(':');
            if (split < 1 || total > 16384 || headers.Count >= 50)
                throw new WireFault(400, "Invalid HTTP headers");
            var name = line[..split];
            if (!name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') ||
                !headers.TryAdd(name, line[(split + 1)..].Trim(' ', '\t')))
                throw new WireFault(400, "Invalid or duplicate header");
        }
        var limit = route == "/Upload" ? uploadLimit : 8L * 1024 * 1024;
        var chunked = headers.TryGetValue("Transfer-Encoding", out var transfer);
        long length = 0;
        if (chunked)
        {
            if (method != "POST" || !string.Equals(transfer, "chunked", StringComparison.OrdinalIgnoreCase) ||
                headers.ContainsKey("Content-Length"))
                throw new WireFault(400, "Ambiguous body framing");
        }
        else if (headers.TryGetValue("Content-Length", out var value))
        {
            if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out length) || length < 0)
                throw new WireFault(411, "A body length is required");
            if (length > limit || (method != "POST" && length != 0))
                throw new WireFault(413, "Body exceeds limit");
        }
        else if (method == "POST" && route != "/Discover")
        {
            throw new WireFault(411, "A body length is required");
        }
        var expect = headers.GetValueOrDefault("Expect");
        if (expect != null && !string.Equals(expect, "100-continue", StringComparison.OrdinalIgnoreCase))
            throw new WireFault(417, "Unsupported expectation");
        bool keepAlive = !string.Equals(headers.GetValueOrDefault("Connection"), "close", StringComparison.OrdinalIgnoreCase);
        return new WireRequest(method, route, headers, new WireBody(this, chunked, length, limit), expect != null, keepAlive);
    }
}

internal sealed record WireRequest(string Method, string Route, Dictionary<string, string> Headers, WireBody Body, bool ExpectContinue, bool KeepAlive);

internal abstract class InputStream : Stream
{
    public override bool CanRead => true;
    public override bool CanWrite => false;
    public override bool CanSeek => false;
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Length => throw new NotSupportedException();
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    public override abstract ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

internal sealed class WireBody(WireReader reader, bool chunked, long length, long limit) : InputStream
{
    private long remaining = length, total;
    private bool finished, separator;
    internal long BytesRead => total;
    internal bool IsChunked => chunked;
    internal bool IsAwaitingNextChunk => chunked && !finished && remaining == 0 && !reader.HasBufferedBytes;
    internal Action? OnPayloadRead { private get; set; }

    internal async ValueTask<bool> HasMoreChunkedDataAsync(int pollMs, CancellationToken cancellationToken = default)
    {
        if (!chunked || finished) return false;
        if (remaining > 0) return true;
        if (separator)
        {
            if (await reader.LineAsync(0, cancellationToken) != "")
                throw new WireFault(400, "Missing chunk terminator");
            separator = false;
        }
        return reader.HasBufferedOrSocketData(pollMs);
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (finished || buffer.IsEmpty) return 0;
        if (chunked && remaining == 0)
        {
            if (separator && await reader.LineAsync(0, cancellationToken) != "")
                throw new WireFault(400, "Missing chunk terminator");
            var line = await reader.LineAsync(128, cancellationToken);
            // Only unextended chunks are used by this endpoint.
            if (line.Length is 0 or > 15 || !long.TryParse(line, NumberStyles.AllowHexSpecifier,
                    CultureInfo.InvariantCulture, out remaining) || remaining < 0)
                throw new WireFault(400, "Invalid chunk length");
            if (remaining > limit - total) throw new WireFault(413, "Body exceeds limit");
            separator = true;
            if (remaining == 0 && await reader.LineAsync(0, cancellationToken) != "")
                throw new WireFault(400, "Unexpected trailer");
        }
        if (remaining == 0) { finished = true; return 0; }
        var read = await reader.ReadSomeAsync(buffer[..(int)Math.Min(buffer.Length, remaining)], cancellationToken);
        if (read == 0) throw new EndOfStreamException();
        remaining -= read;
        total += read;
        OnPayloadRead?.Invoke();
        return read;
    }
}
