using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace MarcoDrop.Protocol;

// Bounded binary and XML property-list reader and binary property-list writer.
internal static class PlistCodec
{
    private const int MaxBytes = 8 * 1024 * 1024;
    private const int MaxNodes = 16384;
    private const int MaxDepth = 32;
    private static readonly Encoding Utf16 = new UnicodeEncoding(true, false, true);

    public static Dictionary<string, object?> Read(byte[] data)
    {
        if (data.Length is 0 or > MaxBytes) throw Invalid();
        try
        {
            object? root;
            if (data.AsSpan().StartsWith("bplist00"u8)) root = new BinaryReader(data).ReadRoot();
            else
            {
                using var input = new MemoryStream(data, false);
                using var reader = XmlReader.Create(input, new XmlReaderSettings
                {
                    DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, MaxCharactersInDocument = MaxBytes
                });
                // Check depth while streaming. XElement can then hold the bounded XML tree.
                var elements = 0;
                while (reader.Read())
                    if (reader.Depth > MaxDepth || reader.NodeType == XmlNodeType.Element && ++elements > MaxNodes) throw Invalid();
                input.Position = 0;
                using var second = XmlReader.Create(input, reader.Settings);
                var plist = XDocument.Load(second).Root;
                if (plist?.Name != "plist") throw Invalid();
                var children = plist.Elements().ToArray();
                if (children.Length != 1) throw Invalid();
                root = FromXml(children[0]);
            }
            return root as Dictionary<string, object?> ?? throw Invalid();
        }
        catch (Exception e) when (e is XmlException or FormatException or OverflowException or DecoderFallbackException)
        {
            throw new InvalidDataException("Malformed property list.", e);
        }
    }

    private static object? FromXml(XElement x)
    {
        if (x.Name.NamespaceName.Length != 0) throw Invalid();
        if (x.Name == "array") return x.Elements().Select(FromXml).ToList();
        if (x.Name == "dict")
        {
            var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
            using var entries = x.Elements().GetEnumerator();
            while (entries.MoveNext())
            {
                if (entries.Current.Name != "key" || entries.Current.HasElements) throw Invalid();
                string key = entries.Current.Value;
                if (!entries.MoveNext() || !dict.TryAdd(key, FromXml(entries.Current))) throw Invalid();
            }
            return dict;
        }
        if (x.HasElements) throw Invalid();
        return x.Name.LocalName switch
        {
            "string" => x.Value, "integer" => long.Parse(x.Value, CultureInfo.InvariantCulture),
            "data" => Convert.FromBase64String(x.Value), "true" => true, "false" => false,
            "date" => XmlConvert.ToDateTimeOffset(x.Value), "real" => XmlConvert.ToDouble(x.Value),
            _ => throw Invalid()
        };
    }

    private sealed class BinaryReader
    {
        private readonly byte[] data;
        private readonly int[] offsets;
        private readonly int end, refSize, root;
        private readonly HashSet<int> active = new();
        private int remaining = MaxNodes;
        private int remainingPayload = 4 * MaxBytes;

        public BinaryReader(byte[] bytes)
        {
            data = bytes;
            if (data.Length < 42) throw Invalid();
            var trailer = data.AsSpan(data.Length - 32);
            int offsetSize = trailer[6];
            refSize = trailer[7];
            int count = Size(trailer.Slice(8, 8));
            root = Size(trailer.Slice(16, 8));
            end = Size(trailer.Slice(24, 8));
            if (offsetSize is < 1 or > 8 || refSize is < 1 or > 8 || count is < 1 or > MaxNodes
                || root >= count || end < 9 || (long)end + (long)count * offsetSize != data.Length - 32) throw Invalid();
            offsets = new int[count];
            for (int i = 0; i < count; i++)
            {
                int p = Size(data.AsSpan(end + i * offsetSize, offsetSize));
                if (p < 8 || p >= end) throw Invalid();
                offsets[i] = p;
            }
        }

        public object? ReadRoot() => Value(root);

        private ReadOnlySpan<byte> Take(ref int p, int size)
        {
            if (size < 0 || size > end - p) throw Invalid();
            var slice = data.AsSpan(p, size);
            p += size;
            return slice;
        }

        private object? Value(int id)
        {
            if ((uint)id >= offsets.Length || --remaining < 0 || active.Count >= MaxDepth || !active.Add(id)) throw Invalid();
            try
            {
                int p = offsets[id];
                byte tag = Take(ref p, 1)[0];
                int kind = tag >> 4, n = tag & 15;
                if (kind == 0) return n switch { 0 => null, 8 => false, 9 => true, _ => throw Invalid() };
                if (kind == 1 && n <= 3) return unchecked((long)Number(Take(ref p, 1 << n)));
                if (kind == 2 && n == 2) return (double)BinaryPrimitives.ReadSingleBigEndian(Take(ref p, 4));
                if (kind == 2 && n == 3) return BinaryPrimitives.ReadDoubleBigEndian(Take(ref p, 8));
                if (kind == 3 && n == 3) return BinaryPrimitives.ReadDoubleBigEndian(Take(ref p, 8)); // Apple epoch seconds
                if (kind == 8 && n <= 7) return unchecked((long)Number(Take(ref p, n + 1))); // CFKeyedArchiverUID
                if (kind is not (4 or 5 or 6 or 10 or 12 or 13)) throw Invalid();
                if (n == 15)
                {
                    int lengthTag = Take(ref p, 1)[0];
                    if (lengthTag is < 16 or > 19) throw Invalid();
                    n = Size(Take(ref p, 1 << (lengthTag & 15)));
                }
                if (kind is 4 or 5 or 6)
                {
                    int size = checked(n * (kind == 6 ? 2 : 1));
                    if (size > remainingPayload) throw Invalid();
                    remainingPayload -= size;
                    var bytes = Take(ref p, size);
                    return kind switch { 4 => bytes.ToArray(), 5 => Encoding.ASCII.GetString(bytes), _ => Utf16.GetString(bytes) };
                }
                if (n > remaining / (kind == 13 ? 2 : 1)) throw Invalid();
                var refs = Take(ref p, checked(n * refSize * (kind == 13 ? 2 : 1)));
                if (kind is 10 or 12)
                {
                    var list = new List<object?>(n);
                    for (int i = 0; i < n; i++) list.Add(Value(Size(refs.Slice(i * refSize, refSize))));
                    return list;
                }
                var dict = new Dictionary<string, object?>(n, StringComparer.Ordinal);
                for (int i = 0; i < n; i++)
                {
                    var key = Value(Size(refs.Slice(i * refSize, refSize))) as string ?? throw Invalid();
                    if (!dict.TryAdd(key, Value(Size(refs.Slice((n + i) * refSize, refSize))))) throw Invalid();
                }
                return dict;
            }
            finally { active.Remove(id); }
        }
    }

    private static ulong Number(ReadOnlySpan<byte> bytes)
    {
        ulong value = 0;
        foreach (byte b in bytes) value = (value << 8) | b;
        return value;
    }

    private static int Size(ReadOnlySpan<byte> bytes) => checked((int)Number(bytes));
    private static InvalidDataException Invalid() => new("Invalid or unsupported property list.");

    public static byte[] Write(Dictionary<string, object?> value)
    {
        var objects = new List<(object? Value, int[] References)>();
        Include(value, 0);
        int referenceBytes = objects.Count <= 256 ? 1 : 2;
        using var output = new MemoryStream();
        output.Write("bplist00"u8);
        var offsets = new List<int>(objects.Count);
        foreach (var entry in objects) WriteObject(entry.Value, entry.References);
        int table = checked((int)output.Position);
        foreach (int offset in offsets) WriteNumber(output, (ulong)offset, 4);
        output.Write(new byte[6]);
        output.WriteByte(4);
        output.WriteByte((byte)referenceBytes);
        WriteNumber(output, (ulong)offsets.Count, 8);
        WriteNumber(output, 0, 8);
        WriteNumber(output, (ulong)table, 8);
        return output.ToArray();

        int Include(object? item, int depth)
        {
            if (depth > MaxDepth || objects.Count >= MaxNodes) throw Invalid();
            int id = objects.Count;
            objects.Add((item, []));
            int[] refs = item switch
            {
                Dictionary<string, object?> dict => dict.Keys.Select(k => Include(k, depth + 1))
                    .Concat(dict.Values.Select(v => Include(v, depth + 1))).ToArray(),
                List<object?> list => list.Select(v => Include(v, depth + 1)).ToArray(),
                _ => [],
            };
            objects[id] = (item, refs);
            return id;
        }

        void WriteObject(object? item, int[] refs)
        {
            offsets.Add(checked((int)output.Position));
            switch (item)
            {
                case Dictionary<string, object?> dict:
                    WriteCount(output, 0xd0, dict.Count);
                    foreach (int id in refs) WriteNumber(output, (ulong)id, referenceBytes);
                    break;
                case List<object?> list:
                    WriteCount(output, 0xa0, list.Count);
                    foreach (int id in refs) WriteNumber(output, (ulong)id, referenceBytes);
                    break;
                case string s:
                    bool ascii = s.All(c => c < 128);
                    WriteCount(output, ascii ? 0x50 : 0x60, s.Length);
                    output.Write((ascii ? Encoding.ASCII : Utf16).GetBytes(s));
                    break;
                case bool flag: output.WriteByte(flag ? (byte)9 : (byte)8); break;
                case byte[] data: WriteCount(output, 0x40, data.Length); output.Write(data); break;
                case int or long:
                    output.WriteByte(0x13);
                    WriteNumber(output, unchecked((ulong)Convert.ToInt64(item)), 8);
                    break;
                default: throw Invalid();
            }
        }
    }

    private static void WriteCount(Stream stream, int marker, int count)
    {
        stream.WriteByte((byte)(marker | Math.Min(count, 15)));
        if (count >= 15)
        {
            stream.WriteByte(0x12);
            WriteNumber(stream, (uint)count, 4);
        }
    }

    private static void WriteNumber(Stream stream, ulong value, int bytes)
    {
        for (int i = bytes - 1; i >= 0; i--) stream.WriteByte((byte)(value >> (i * 8)));
    }
}
