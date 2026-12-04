using System.Buffers.Binary;
using System.IO.Compression;

namespace MarcoDrop.Protocol;

// AirDrop DVZip (§6.6 of the independent Owly specification): a sequence of stored
// or RFC 1950 zlib blocks. The enclosing HTTP body supplies the end boundary.
internal sealed class DvZipStream : InputStream
{
    // Local resource limit. Real senders use variable sizes, including 128 KiB blocks.
    private const int MaxBlockBytes = 16 * 1024 * 1024;
    private readonly Stream body;
    private readonly long maxDecodedBytes;
    private readonly byte[] header = new byte[4];
    private readonly byte[] overflowProbe = new byte[1];
    private int storedRemaining, blockDecoded;
    private long totalDecoded;
    private bool finished;
    private CompressedBlock? compressed;
    private ZLibStream? inflater;

    internal DvZipStream(Stream body, long maxDecodedBytes)
    {
        ArgumentNullException.ThrowIfNull(body);
        ArgumentOutOfRangeException.ThrowIfNegative(maxDecodedBytes);
        this.body = body;
        this.maxDecodedBytes = maxDecodedBytes;
    }

    internal bool HasOpenBlock => !finished && (storedRemaining > 0 || inflater != null);

    internal async ValueTask<int> DrainCurrentBlockAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty || !HasOpenBlock) return 0;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (storedRemaining > 0)
            {
                int n = await body.ReadAsync(buffer[..Math.Min(buffer.Length, storedRemaining)], cancellationToken);
                if (n == 0) throw Truncated();
                storedRemaining -= n;
                totalDecoded += n;
                return n;
            }
            if (inflater != null)
            {
                int available = (int)Math.Min(maxDecodedBytes - totalDecoded, MaxBlockBytes - blockDecoded);
                var output = available == 0 ? overflowProbe.AsMemory() : buffer[..Math.Min(buffer.Length, available)];
                int n = await inflater.ReadAsync(output, cancellationToken);
                if (n > available) throw TooLarge();
                if (n > 0)
                {
                    blockDecoded += n;
                    totalDecoded += n;
                    return n;
                }
                if (blockDecoded == 0 || compressed!.Remaining != 0)
                    throw new WireFault(400, "Empty zlib output or trailing DVZip block data");
                inflater.Dispose();
                inflater = null;
                compressed = null;
            }
            return 0;
        }
        catch (EndOfStreamException) { throw Truncated(); }
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty || finished) return 0;
        try
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (storedRemaining > 0)
                {
                    int n = await body.ReadAsync(buffer[..Math.Min(buffer.Length, storedRemaining)], cancellationToken);
                    if (n == 0) throw Truncated();
                    storedRemaining -= n;
                    totalDecoded += n;
                    return n;
                }
                if (inflater != null)
                {
                    int available = (int)Math.Min(maxDecodedBytes - totalDecoded, MaxBlockBytes - blockDecoded);
                    // At the limit we still need to drive zlib through its checksum and end marker.
                    var output = available == 0 ? overflowProbe.AsMemory() : buffer[..Math.Min(buffer.Length, available)];
                    int n = await inflater.ReadAsync(output, cancellationToken);
                    if (n > available) throw TooLarge();
                    if (n > 0)
                    {
                        blockDecoded += n;
                        totalDecoded += n;
                        return n;
                    }
                    if (blockDecoded == 0 || compressed!.Remaining != 0)
                        throw new WireFault(400, "Empty zlib output or trailing DVZip block data");
                    inflater.Dispose();
                    inflater = null;
                    compressed = null;
                }

                int headerBytes = await body.ReadAtLeastAsync(header, header.Length, throwOnEndOfStream: false, cancellationToken);
                if (headerBytes == 0) { finished = true; return 0; }
                if (headerBytes != header.Length) throw Truncated();
                uint tag = BinaryPrimitives.ReadUInt32BigEndian(header);
                int length = (int)(tag & 0x7fff_ffff);
                if (length == 0) throw new WireFault(400, "Empty DVZip block");
                if (length > MaxBlockBytes) throw TooLarge();
                if ((tag & 0x8000_0000) != 0)
                {
                    if (length > maxDecodedBytes - totalDecoded) throw TooLarge();
                    storedRemaining = length;
                }
                else
                {
                    blockDecoded = 0;
                    compressed = new CompressedBlock(body, length);
                    inflater = new ZLibStream(compressed, CompressionMode.Decompress);
                }
            }
        }
        catch (EndOfStreamException) { throw Truncated(); }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) inflater?.Dispose();
        base.Dispose(disposing);
    }

    private static WireFault Truncated() => new(400, "Truncated DVZip block");
    private static WireFault TooLarge() => new(413, "DVZip block or decoded archive exceeds limit");

    private sealed class CompressedBlock(Stream source, int length) : InputStream
    {
        internal int Remaining { get; private set; } = length;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (buffer.IsEmpty) return 0;
            if (Remaining == 0) throw Truncated();
            // Give zlib the final byte separately: read-ahead cannot hide trailing bytes.
            // If zlib asks for anything beyond it, even its Adler-32 trailer was incomplete.
            int take = Math.Min(buffer.Length, Remaining == 1 ? 1 : Remaining - 1);
            int n = await source.ReadAsync(buffer[..take], cancellationToken);
            if (n == 0) throw Truncated();
            Remaining -= n;
            return n;
        }
    }
}
