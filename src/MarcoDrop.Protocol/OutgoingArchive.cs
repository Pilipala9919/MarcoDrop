using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace MarcoDrop.Protocol;

internal sealed record SendFile(string Name, FileStream Source, long Length) : IDisposable
{
    internal static SendFile Open(string path)
    {
        string full = Path.GetFullPath(path);
        if ((File.GetAttributes(full) & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
            throw new ArgumentException("请选择常规文件。", nameof(path));
        var stream = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read, 65536,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        try { return new SendFile(Path.GetFileName(full), stream, stream.Length); }
        catch { stream.Dispose(); throw; }
    }

    internal Dictionary<string, object?> Manifest() => new()
    {
        ["FileName"] = Name, ["FileBomPath"] = "./" + Name, ["FileSize"] = Length,
        ["FileIsDirectory"] = false, ["ShouldConvertMediaFormats"] = false,
        ["FileType"] = Path.GetExtension(Name).ToLowerInvariant() switch
        {
            ".jpg" or ".jpeg" => "public.jpeg", ".png" => "public.png", ".heic" => "public.heic",
            ".heif" => "public.heif", ".gif" => "com.compuserve.gif", ".pdf" => "com.adobe.pdf",
            ".mp4" => "public.mpeg-4", ".mov" => "com.apple.quicktime-movie", ".txt" => "public.plain-text",
            _ => "public.data",
        }
    };
    public void Dispose() => Source.Dispose();
}

internal static class OutgoingArchive
{
    private const int BlockSize = 65536;
    internal static async Task<IReadOnlyList<SentFileEvidence>> WriteAsync(Stream network, IReadOnlyList<SendFile> files, bool dvZip,
        Action<int> progress, CancellationToken token)
    {
        var sentFiles = new List<SentFileEvidence>(files.Count);
        using var chunks = new ChunkWriter(network, token);
        var encoded = new byte[BlockSize + 4];
        var plain = new byte[BlockSize];
        int used = 0;
        using var compressed = new MemoryStream(BlockSize + 64);
        // Keep scoped file reads, estimates and archive names on the same open handles.
        var scratch = new byte[BlockSize];
        await using (var gzip = dvZip ? null : new GZipStream(chunks, CompressionLevel.Fastest, leaveOpen: true))
        {
            async ValueTask AppendAsync(ReadOnlyMemory<byte> input)
            {
                if (gzip != null) { await gzip.WriteAsync(input, token); return; }
                while (!input.IsEmpty)
                {
                    int take = Math.Min(input.Length, BlockSize - used);
                    input[..take].CopyTo(plain.AsMemory(used));
                    used += take;
                    input = input[take..];
                    if (used == BlockSize) await FlushBlockAsync();
                }
            }

            async ValueTask FlushBlockAsync()
            {
                token.ThrowIfCancellationRequested();
                compressed.SetLength(0);
                using (var block = new ZLibStream(compressed, CompressionLevel.Fastest, leaveOpen: true))
                    block.Write(plain, 0, used);
                int packed = (int)compressed.Length;
                bool stored = packed >= used;
                int n = stored ? used : packed;
                BinaryPrimitives.WriteUInt32BigEndian(encoded, (uint)n | (stored ? 0x80000000u : 0u));
                (stored ? plain : compressed.GetBuffer()).AsMemory(0, n).CopyTo(encoded.AsMemory(4));
                await chunks.WriteAsync(encoded.AsMemory(0, n + 4), token);
                used = 0;
            }

            int inode = 1;
            await AppendAsync(Member(".", inode++, 0x41ed, 0));
            foreach (var file in files)
            {
                using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await AppendAsync(Member("./" + file.Name, inode++, 0x81a4, file.Length));
                for (long left = file.Length; left > 0;)
                {
                    token.ThrowIfCancellationRequested();
                    int n = await file.Source.ReadAsync(scratch.AsMemory(0, (int)Math.Min(scratch.Length, left)), token);
                    if (n == 0) throw new EndOfStreamException("发送文件在传输期间变短。");
                    digest.AppendData(scratch, 0, n);
                    await AppendAsync(scratch.AsMemory(0, n));
                    left -= n;
                    progress(n);
                }
                if (file.Source.Length != file.Length) throw new IOException("发送文件在传输期间发生变化。");
                sentFiles.Add(new(file.Name, file.Source.Name, file.Length, Convert.ToHexString(digest.GetHashAndReset())));
            }
            token.ThrowIfCancellationRequested();
            await AppendAsync(Member("TRAILER!!!", 0, 0, 0));
            if (dvZip && used > 0) await FlushBlockAsync();
        }
        await network.WriteAsync("0\r\n\r\n"u8.ToArray(), token);
        await network.FlushAsync(token);
        return sentFiles;
    }

    // POSIX portable ASCII CPIO has no padding between its 76-byte header,
    // UTF-8 filename including NUL and file payload.
    private static byte[] Member(string name, int inode, int mode, long size)
    {
        var nameBytes = Encoding.UTF8.GetBytes(name + "\0");
        static string Oct(long v, int width) => Convert.ToString(v, 8).PadLeft(width, '0');
        var header = "070707000000" + Oct(inode, 6) + Oct(mode, 6) + "000000000000000001000000" +
            "00000000000" + Oct(nameBytes.Length, 6) + Oct(size, 11);
        var result = new byte[76 + nameBytes.Length];
        Encoding.ASCII.GetBytes(header, result);
        nameBytes.CopyTo(result, 76);
        return result;
    }

    private sealed class ChunkWriter(Stream inner, CancellationToken operationToken) : Stream
    {
        private readonly byte[] packet = new byte[BlockSize + 32];
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken token = default)
        {
            while (!data.IsEmpty)
            {
                operationToken.ThrowIfCancellationRequested();
                int length = Math.Min(data.Length, BlockSize + 4);
                int head = Encoding.ASCII.GetBytes(length.ToString("x", CultureInfo.InvariantCulture) + "\r\n", packet);
                data[..length].CopyTo(packet.AsMemory(head));
                packet[head + length] = 13;
                packet[head + length + 1] = 10;
                // Keep the short framing and the payload in one TLS write.
                await inner.WriteAsync(packet.AsMemory(0, head + length + 2), operationToken);
                data = data[length..];
            }
        }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken token) =>
            WriteAsync(buffer.AsMemory(offset, count), token).AsTask();
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken token) => inner.FlushAsync(operationToken);
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
