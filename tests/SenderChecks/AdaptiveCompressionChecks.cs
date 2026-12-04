using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using MarcoDrop.Protocol;

internal static class AdaptiveCompressionChecks
{
    private const int BlockSize = 65536;

    internal static async Task RunAsync(string directory)
    {
        const string firstName = "mixed.bin", secondName = "next.bin";
        int fileOffset = MemberLength(".") + MemberLength("./" + firstName);
        byte[] input = new byte[10 * BlockSize];
        new Random(7301).NextBytes(input);
        // Full zlib recognizes this 16 KiB repetition, but a 256-byte window
        // looks random. This exercises the mandatory full probe after three skips.
        byte[] pattern = new byte[16 * 1024];
        new Random(1759).NextBytes(pattern);
        foreach (int block in new[] { 1, 2, 3, 4, 5, 9 })
            for (int offset = 0; offset < BlockSize; offset += pattern.Length)
                pattern.CopyTo(input, block * BlockSize + offset);
        Array.Clear(input, 7 * BlockSize, BlockSize);
        string path = Path.Combine(directory, firstName), next = Path.Combine(directory, secondName);
        await File.WriteAllBytesAsync(path, input[fileOffset..]);
        byte[] second = input[BlockSize..(3 * BlockSize + 2200)];
        Array.Clear(second, second.Length - 2200, 2200);
        await File.WriteAllBytesAsync(next, second);
        var (cpio, frames, _) = await EncodeAsync([path, next], false);
        // 0 includes a CPIO header, then noise -> hidden pattern -> noise -> zeros
        // -> noise -> hidden pattern. The second file must resume compression.
        bool[] expectedStored = [true, true, true, false, false, true, false, true, true, false, false, false];
        if (!frames.Skip(1).Select(tag => (tag & 0x8000_0000u) != 0).SequenceEqual(expectedStored))
            throw new InvalidDataException("Unexpected raw/compressed DVZip pattern.");
        if (!input.AsSpan(fileOffset).SequenceEqual(cpio.AsSpan(fileOffset, input.Length - fileOffset)) ||
            !second.AsSpan().SequenceEqual(cpio.AsSpan(input.Length + MemberLength("./" + secondName), second.Length)))
            throw new InvalidDataException("Mixed-content DVZip changed file bytes.");
        await SmallerBlocksAsync(directory);
        Console.WriteLine("Passed adaptive DVZip transitions, AX101 text savings, media, file boundaries, partial blocks and SHA-256.");
    }

    private static async Task SmallerBlocksAsync(string directory)
    {
        string first = Path.Combine(directory, "code.txt"), next = Path.Combine(directory, "more.txt");
        string media = Path.Combine(AppContext.BaseDirectory, "SendMedia", "MarcoDrop-video.mp4");
        int firstStart = MemberLength(".") + MemberLength("./code.txt"), secondHeader = MemberLength("./more.txt");
        byte[] code = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Range(0, 15000).Select(i =>
            $"public int Value{i} => lookup[{i * 17 % 397}] + {i % 29};\n")));
        var content = code[..(5 * BlockSize - firstStart)];
        new Random(815).NextBytes(content.AsSpan(2 * BlockSize - firstStart, BlockSize));
        await File.WriteAllBytesAsync(first, content);
        await File.WriteAllBytesAsync(next, code[..(2 * BlockSize - secondHeader)]);
        string[] paths = [first, next, media];
        var fast = await EncodeAsync(paths, false);
        var small = await EncodeAsync(paths, true);
        // First block is evidence. Noise at block 2 clears confidence; block 3
        // must reestablish it. Block 5 begins another file. From 7 on is MP4.
        for (int i = 0; i < fast.Tags.Length; i++)
        {
            bool expectSmaller = i is 1 or 4 or 6;
            if (!(expectSmaller ? small.Tags[i] < fast.Tags[i] : small.Tags[i] == fast.Tags[i]))
                throw new InvalidDataException($"Unexpected AX101 encoding decision at block {i}.");
        }
        if (!fast.Cpio.AsSpan().SequenceEqual(small.Cpio) || !fast.Files.SequenceEqual(small.Files))
            throw new InvalidDataException("Changing the compression level changed the archive or receipt.");
        int memberOffset = MemberLength(".");
        foreach (var file in small.Files)
        {
            byte[] expected = await File.ReadAllBytesAsync(file.FullPath);
            memberOffset += MemberLength("./" + file.FileName);
            if (!expected.AsSpan().SequenceEqual(small.Cpio.AsSpan(memberOffset, expected.Length)) ||
                file.Sha256 != Convert.ToHexString(SHA256.HashData(expected)))
                throw new InvalidDataException("The decoded bytes or receipt do not match the input file.");
            memberOffset += expected.Length;
        }

        await File.WriteAllBytesAsync(first, code[..(2 * BlockSize + 8192)]);
        var fastTail = await EncodeAsync([first], false);
        var smallTail = await EncodeAsync([first], true);
        if (smallTail.Tags.Length != 3 || smallTail.Tags[1] >= fastTail.Tags[1] ||
            smallTail.Tags[2] != fastTail.Tags[2] || !smallTail.Cpio.AsSpan().SequenceEqual(fastTail.Cpio))
            throw new InvalidDataException("A short compressible tail must keep the fast encoding.");
    }

    private static async Task<(byte[] Cpio, uint[] Tags, IReadOnlyList<SentFileEvidence> Files)>
        EncodeAsync(string[] paths, bool preferSmallerBlocks)
    {
        var files = paths.Select(SendFile.Open).ToArray();
        using var wire = new MemoryStream();
        IReadOnlyList<SentFileEvidence> evidence;
        try { evidence = await OutgoingArchive.WriteAsync(wire, files, true, _ => { }, CancellationToken.None, preferSmallerBlocks); }
        finally { foreach (var file in files) file.Dispose(); }
        wire.Position = 0;
        using var body = new WireBody(new WireReader(wire), true, 0, 2_000_000);
        using var dvzip = new MemoryStream();
        await body.CopyToAsync(dvzip);
        using var decoded = new MemoryStream();
        var tags = new List<uint>();
        byte[] header = new byte[4];
        dvzip.Position = 0;
        while (dvzip.Position < dvzip.Length)
        {
            dvzip.ReadExactly(header);
            uint tag = BinaryPrimitives.ReadUInt32BigEndian(header);
            bool raw = (tag & 0x8000_0000u) != 0;
            int count = (int)(tag & 0x7fff_ffff);
            if (count is <= 0 or > BlockSize) throw new InvalidDataException("Invalid DVZip block size.");
            byte[] payload = new byte[count];
            dvzip.ReadExactly(payload);
            tags.Add(tag);
            if (raw) decoded.Write(payload);
            else
            {
                using var packed = new MemoryStream(payload);
                using var zlib = new ZLibStream(packed, CompressionMode.Decompress);
                zlib.CopyTo(decoded);
            }
        }
        return (decoded.ToArray(), tags.ToArray(), evidence);
    }

    private static int MemberLength(string name) => 76 + Encoding.UTF8.GetByteCount(name) + 1;
}
