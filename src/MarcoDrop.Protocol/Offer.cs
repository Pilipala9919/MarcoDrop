using System.Globalization;
using System.Text;

namespace MarcoDrop.Protocol;

internal sealed record OfferedFile(string Name, string ArchivePath, long? Size);

internal sealed record IncomingOffer(string Sender, string? TransferId, List<OfferedFile> Files, bool ConvertMediaFormats = false)
{
    internal static IncomingOffer Parse(Dictionary<string, object?> data, long limit)
    {
        if (data.GetValueOrDefault("Files") is not List<object?> files || files.Count is < 1 or > 64)
            throw new WireFault(400, "Expected 1–64 regular files");
        bool convertMedia = data.TryGetValue("ConvertMediaFormats", out var cmf) && cmf is true or 1L;
        var result = new List<OfferedFile>(files.Count);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var file in files)
        {
            if (file is not Dictionary<string, object?> item ||
                item.GetValueOrDefault("FileName") is not string name ||
                (item.TryGetValue("FileIsDirectory", out var directory) && directory is not (false or 0L)))
                throw new WireFault(400, "Only regular files are supported");
            SafeComponent(name);
            if (!names.Add(name.Normalize())) throw new WireFault(400, "Duplicate file name");
            var path = name;
            if (item.TryGetValue("FileBomPath", out var bom))
            {
                if (bom is not string raw || string.IsNullOrWhiteSpace(raw))
                    throw new WireFault(400, "Invalid archive path");
                path = raw.StartsWith("./", StringComparison.Ordinal) ? raw[2..] : raw;
                var components = path.Split('/');
                if (components.Length is < 1 or > 4 || components[^1] != name)
                    throw new WireFault(400, "Archive path differs from offer");
                foreach (var component in components) SafeComponent(component);
            }
            long? size = null;
            if (item.TryGetValue("FileSize", out var value))
            {
                if (value is not long bytes || bytes < 0 || bytes > limit - total)
                    throw new WireFault(413, "Offered size exceeds limit");
                total += bytes;
                size = bytes;
            }
            result.Add(new OfferedFile(name, path, size));
        }
        string? transferId = null;
        if (data.TryGetValue("TransferID", out var id) && id is not null)
        {
            if (id is Dictionary<string, object?> map)
            {
                if (map.GetValueOrDefault("id") is not string text || !Guid.TryParseExact(text, "D", out var guid))
                    throw new WireFault(400, "Invalid transfer identifier");
                transferId = guid.ToString("D");
            }
            else if (id is string rawId && !string.IsNullOrWhiteSpace(rawId) && rawId.Length <= 128 && !HasHiddenCharacters(rawId))
            {
                transferId = rawId.Trim();
            }
            else
            {
                throw new WireFault(400, "Invalid transfer identifier");
            }
        }
        var rawSender = data.GetValueOrDefault("SenderComputerName") as string ?? "未知设备";
        var sender = StripBenignBidiIsolates(rawSender);
        if (sender.Length > 128 || string.IsNullOrWhiteSpace(sender) || HasHiddenCharacters(sender))
            throw new WireFault(400, "Invalid sender name");
        return new IncomingOffer(sender, transferId, result, convertMedia);
    }

    // iOS wraps bilingual/Chinese owner names in FSI..PDI (U+2068..U+2069) in SenderComputerName.
    // Strip harmless directional isolates/marks while still rejecting bidi overrides (U+202A..U+202E).
    private static string StripBenignBidiIsolates(string value)
    {
        if (string.IsNullOrEmpty(value)) return value;
        var sb = new StringBuilder(value.Length);
        foreach (var r in value.EnumerateRunes())
        {
            int v = r.Value;
            if (v is 0x200E or 0x200F or 0x2066 or 0x2067 or 0x2068 or 0x2069 or 0xFEFF)
                continue;
            sb.Append(r.ToString());
        }
        return sb.ToString().Trim();
    }

    private static bool HasHiddenCharacters(string value) => value.EnumerateRunes().Any(r =>
        Rune.GetUnicodeCategory(r) is UnicodeCategory.Control or UnicodeCategory.Format or
            UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator);

    private static void SafeComponent(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 200 || Encoding.UTF8.GetByteCount(value) > 255 ||
            value is "." or ".." or "TRAILER!!!" || value.EndsWith(' ') || value.EndsWith('.') ||
            value.Any(c => "<>:\"/\\|?*".Contains(c)) || HasHiddenCharacters(value))
            throw new WireFault(400, "Unsafe file name");
        var stem = value.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CLOCK$" or "CONIN$" or "CONOUT$" ||
            stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) &&
            "0123456789¹²³".Contains(stem[3]))
            throw new WireFault(400, "Reserved Windows file name");
    }
}
