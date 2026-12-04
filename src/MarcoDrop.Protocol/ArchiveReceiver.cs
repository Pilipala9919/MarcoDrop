using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace MarcoDrop.Protocol;

internal enum ArchiveEncoding { Gzip, DvZip }
internal sealed record SavedFile(string FullPath, long Bytes, string? Sha256);

internal static class ArchiveReceiver
{
    private const int ArchiveOverheadLimit = 1024 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly uint[] CrcTable = MakeTable();

    internal static async Task<IReadOnlyList<SavedFile>> SaveAsync(Stream body, ArchiveEncoding encoding, IncomingOffer offer,
        string root, long limit, bool hashFiles, CancellationToken token)
    {
        root = Path.GetFullPath(root);
        Directory.CreateDirectory(root);
        CheckDirectory(root);
        var stage = Path.Combine(root, ".marcodrop-" + Guid.NewGuid().ToString("N") + ".partial");
        Directory.CreateDirectory(stage);
        var staged = new List<(string Part, string Name, long Bytes, string? Sha256)>();
        try
        {
            var offered = offer.Files.ToDictionary(f => f.ArchivePath, StringComparer.Ordinal);
            var directories = new HashSet<string>(StringComparer.Ordinal) { "." };
            var sidecars = new HashSet<string>(StringComparer.Ordinal) { "._." };
            foreach (var path in offered.Keys)
            {
                int slash = 0;
                while ((slash = path.IndexOf('/', slash)) > 0)
                {
                    string dir = path[..slash];
                    directories.Add(dir);
                    int parentSlash = dir.LastIndexOf('/') + 1;
                    string dirSidecar = dir.Insert(parentSlash, "._");
                    if (!offered.ContainsKey(dirSidecar)) sidecars.Add(dirSidecar);
                    slash++;
                }
                var leafStart = path.LastIndexOf('/') + 1;
                // iOS may send one AppleDouble sibling before or after its corresponding file.
                var sibling = path.Insert(leafStart, "._");
                if (!offered.ContainsKey(sibling)) sidecars.Add(sibling);
            }

            long archiveLimit = limit + ArchiveOverheadLimit;
            var footer = encoding == ArchiveEncoding.Gzip ? new FooterStream(body) : null;
            using Stream unpacked = footer is null ? new DvZipStream(body, archiveLimit)
                : new GZipStream(footer, CompressionMode.Decompress, leaveOpen: true);
            // DVZip validates each independent block and its total decoded length.
            var gzipData = footer is null ? null : new VerifiedStream(unpacked, archiveLimit);
            Stream decoded = gzipData ?? unpacked;
            var scratch = new byte[65536];
            var nameBytes = new byte[1024];
            var header = new byte[110];
            long written = 0;
            long metadataRemaining = ArchiveOverheadLimit;
            while (true)
            {
                await decoded.ReadExactlyAsync(header.AsMemory(0, 6), token);
                var newc = header.AsSpan(0, 6).SequenceEqual("070701"u8);
                if (!newc && !header.AsSpan(0, 6).SequenceEqual("070707"u8))
                    throw new WireFault(400, "Unsupported CPIO format");
                var headerLength = newc ? 110 : 76;
                await decoded.ReadExactlyAsync(header.AsMemory(6, headerLength - 6), token);
                var mode = newc ? Number(header, 14, 8, 16) : Number(header, 18, 6, 8);
                var links = newc ? Number(header, 38, 8, 16) : Number(header, 36, 6, 8);
                var size = newc ? Number(header, 54, 8, 16) : Number(header, 65, 11, 8);
                var nameSize = newc ? Number(header, 94, 8, 16) : Number(header, 59, 6, 8);
                if (nameSize is < 2 or > 1024) throw new WireFault(400, "Invalid CPIO entry name length");
                await decoded.ReadExactlyAsync(nameBytes.AsMemory(0, (int)nameSize), token);
                if (nameBytes[nameSize - 1] != 0) throw new WireFault(400, "Unterminated CPIO name");
                var name = StrictUtf8.GetString(nameBytes, 0, (int)nameSize - 1);
                if (newc) await PadAsync(decoded, scratch, headerLength + nameSize, token);
                if (name == "TRAILER!!!")
                {
                    if (size != 0 || offered.Count != 0) throw new WireFault(400, "Incomplete CPIO archive");
                    break;
                }
                if (name.StartsWith("./", StringComparison.Ordinal)) name = name[2..];
                if ((mode & 0xf000) == 0x4000 && size == 0 && directories.Contains(name)) continue;
                if ((mode & 0xf000) != 0x8000 || links != 1)
                    throw new WireFault(400, "Unexpected archive entry or link");
                if (!offered.Remove(name, out var item))
                {
                    if (!sidecars.Remove(name)) throw new WireFault(400, "Unexpected archive entry or link");
                    if (size > metadataRemaining) throw new WireFault(413, "Archive metadata exceeds limit");
                    metadataRemaining -= size;
                    await CopyMemberAsync(decoded, Stream.Null, size, newc, scratch, token);
                    continue;
                }
                if (size > limit - written) throw new WireFault(413, "Uncompressed data exceeds limit");
                if (!offer.ConvertMediaFormats && item.Size.HasValue && item.Size.Value != size)
                    throw new WireFault(400, "Size differs from the approved offer");
                var part = Path.Combine(stage, Guid.NewGuid().ToString("N") + ".part");
                using var digest = hashFiles ? IncrementalHash.CreateHash(HashAlgorithmName.SHA256) : null;
                await using (var output = new FileStream(part, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                    65536, FileOptions.Asynchronous | FileOptions.SequentialScan))
                {
                    await CopyMemberAsync(decoded, output, size, newc, scratch, token, digest);
                }
                staged.Add((part, item.Name, size, digest is null ? null : Convert.ToHexString(digest.GetHashAndReset())));
                written += size;
            }
            // Historical CPIO writers pad the last block with zeros, while UP-11 permits
            // chunked senders (iOS CFNetwork) to pause after the TRAILER!!! chunk (\r\n)
            // and wait for HTTP 200 OK before sending 0\r\n\r\n. First finish verifying
            // the active DVZip block / gzip footer, then inspect chunk boundaries cleanly.
            int read;
            long padding = 0;
            void CheckZeroPadding(ReadOnlySpan<byte> span)
            {
                padding += span.Length;
                if (padding > 65536 || span.IndexOfAnyExcept((byte)0) >= 0)
                    throw new WireFault(400, "Invalid data after CPIO trailer");
            }

            if (unpacked is DvZipStream dvZip)
            {
                while (dvZip.HasOpenBlock)
                {
                    read = await dvZip.DrainCurrentBlockAsync(scratch, token);
                    if (read > 0) CheckZeroPadding(scratch.AsSpan(0, read));
                }
            }
            else if (footer != null && gzipData != null)
            {
                while (!footer.Matches(gzipData.Crc, gzipData.Count))
                {
                    read = await decoded.ReadAsync(scratch, token);
                    if (read == 0) break;
                    CheckZeroPadding(scratch.AsSpan(0, read));
                }
            }

            var wireBody = body as WireBody;
            if (wireBody is { IsChunked: true })
            {
                while (await wireBody.HasMoreChunkedDataAsync(80, token))
                {
                    read = await decoded.ReadAsync(scratch, token);
                    if (read == 0) break;
                    CheckZeroPadding(scratch.AsSpan(0, read));
                    if (unpacked is DvZipStream trailingDvZip)
                    {
                        while (trailingDvZip.HasOpenBlock)
                        {
                            int n = await trailingDvZip.DrainCurrentBlockAsync(scratch, token);
                            if (n > 0) CheckZeroPadding(scratch.AsSpan(0, n));
                        }
                    }
                }
            }
            else
            {
                while ((read = await decoded.ReadAsync(scratch, token)) != 0)
                    CheckZeroPadding(scratch.AsSpan(0, read));
            }
            if (footer != null && gzipData != null && !footer.Matches(gzipData.Crc, gzipData.Count))
                throw new WireFault(400, "Missing or damaged gzip footer");
            token.ThrowIfCancellationRequested();
            CheckDirectory(root);
            if (staged.Count == 1)
            {
                var (part, name, bytes, sha256) = staged[0];
                var final = Path.Combine(root, name);
                try { File.Move(part, final, false); }
                catch (IOException) when (File.Exists(final) || Directory.Exists(final))
                {
                    var ext = Path.GetExtension(name);
                    final = Path.Combine(root, $"{Path.GetFileNameWithoutExtension(name)}-{Guid.NewGuid():N}{ext}");
                    File.Move(part, final, false);
                }
                return [new SavedFile(final, bytes, sha256)];
            }
            foreach (var item in staged) File.Move(item.Part, Path.Combine(stage, item.Name), false);
            var batch = Path.Combine(root, $"MarcoDrop-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}");
            Directory.Move(stage, batch);
            return staged.Select(f => new SavedFile(Path.Combine(batch, f.Name), f.Bytes, f.Sha256)).ToArray();
        }
        finally
        {
            if (Directory.Exists(stage)) Directory.Delete(stage, true);
        }
    }

    private static void CheckDirectory(string directory)
    {
        for (DirectoryInfo? node = new(directory); node != null; node = node.Parent)
            if ((node.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Receive directory contains a reparse point");
    }

    private static async Task CopyMemberAsync(Stream input, Stream output, long size, bool newc, byte[] scratch,
        CancellationToken token, IncrementalHash? digest = null)
    {
        for (long left = size; left > 0;)
        {
            var chunk = scratch.AsMemory(0, (int)Math.Min(scratch.Length, left));
            await input.ReadExactlyAsync(chunk, token);
            await output.WriteAsync(chunk, token);
            digest?.AppendData(chunk.Span);
            left -= chunk.Length;
        }
        if (newc) await PadAsync(input, scratch, size, token);
    }

    private static async Task PadAsync(Stream input, byte[] scratch, long preceding, CancellationToken token)
    {
        var length = (int)((4 - preceding % 4) % 4);
        if (length == 0) return;
        await input.ReadExactlyAsync(scratch.AsMemory(0, length), token);
    }

    private static long Number(byte[] input, int start, int count, int radix)
    {
        long value = 0;
        for (int i = start; i < start + count; i++)
        {
            var c = (char)input[i];
            var n = c switch { >= '0' and <= '9' => c - '0', >= 'a' and <= 'f' => c - 'a' + 10,
                >= 'A' and <= 'F' => c - 'A' + 10, _ => -1 };
            if (n < 0 || n >= radix) throw new WireFault(400, "Invalid CPIO numeric field");
            value = value * radix + n;
        }
        return value;
    }

    private static uint[] MakeTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < table.Length; i++)
        {
            uint crc = i;
            for (var bit = 0; bit < 8; bit++) crc = (crc >> 1) ^ ((crc & 1) == 1 ? 0xedb88320u : 0);
            table[i] = crc;
        }
        return table;
    }

    private sealed class VerifiedStream(Stream source, long limit) : InputStream
    {
        private uint crc = uint.MaxValue;
        public uint Crc => ~crc;
        public long Count { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = await source.ReadAsync(buffer, cancellationToken);
            Count += n;
            if (Count > limit) throw new WireFault(413, "Decoded archive exceeds limit");
            for (var i = 0; i < n; i++) crc = CrcTable[(crc ^ buffer.Span[i]) & 255] ^ (crc >> 8);
            return n;
        }
    }

    private sealed class FooterStream(Stream source) : InputStream
    {
        private readonly byte[] tail = new byte[8];
        private long count;
        public bool Matches(uint crc, long size) => count >= 18 &&
            BinaryPrimitives.ReadUInt32LittleEndian(tail) == crc &&
            BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(4)) == unchecked((uint)size);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = await source.ReadAsync(buffer, cancellationToken);
            count += n;
            if (n >= 8) buffer.Slice(n - 8, 8).CopyTo(tail);
            else if (n > 0)
            {
                Array.Copy(tail, n, tail, 0, 8 - n);
                buffer[..n].CopyTo(tail.AsMemory(8 - n));
            }
            return n;
        }
    }
}
