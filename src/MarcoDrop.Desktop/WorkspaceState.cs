using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MarcoDrop.Desktop;

internal sealed class WorkspaceState
{
    public const int HistoryLimit = 100;

    private static bool Portable => DesktopStartupOptions.Current.Portable;

    public string SaveDirectory { get; set; } = Portable
        ? Path.Combine(AppContext.BaseDirectory, "inbox")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "MarcoDrop");
    public List<Receipt> History { get; set; } = [];

    internal static string SettingsPath => Portable
        ? Path.Combine(AppContext.BaseDirectory, "data", "workspace.json")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "MarcoDrop", "workspace.json");

    public static WorkspaceState Load(out string? warning)
    {
        warning = null;
        try
        {
            var bytes = DailyUserFiles.Context.Run(() => File.Exists(SettingsPath) ? File.ReadAllBytes(SettingsPath) : null);
            if (bytes is null) return new();
            var state = JsonSerializer.Deserialize<WorkspaceState>(bytes)
                ?? throw new InvalidDataException("设置内容为空。");
            if (!Path.IsPathFullyQualified(state.SaveDirectory))
                throw new InvalidDataException("收件目录路径无效。");
            state.History = (state.History ?? []).Where(r => r is not null &&
                !string.IsNullOrWhiteSpace(r.FullPath) && Path.IsPathFullyQualified(r.FullPath))
                .Take(HistoryLimit).ToList();
            return state;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or ArgumentException)
        {
            warning = $"无法读取工作区设置“{SettingsPath}”。" + ex.Message;
            return new();
        }
    }

    public void Save(bool folderChanged) => DailyUserFiles.Context.Run(() => { SaveSettings(folderChanged); return true; });

    internal void MergeForSave(WorkspaceState previous, bool folderChanged)
    {
        if (!folderChanged) SaveDirectory = previous.SaveDirectory;
        History = History.Concat(previous.History).DistinctBy(r => (r.FullPath, r.ReceivedAt))
            .OrderByDescending(r => r.ReceivedAt).Take(HistoryLimit).ToList();
    }

    private static FileStream LockSettings()
    {
        string lockFile = SettingsPath + ".lock";
        for (int attempt = 0; ; attempt++)
        {
            try { return new FileStream(lockFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException ex) when (attempt < 10 && (ex.HResult & 0xffff) is 32 or 33)
            { Thread.Sleep(25); }
        }
    }

    private void SaveSettings(bool folderChanged)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
        using var gate = LockSettings();
        if (File.Exists(SettingsPath))
        {
            var previous = Load(out var warning);
            if (warning != null) throw new IOException(warning);
            MergeForSave(previous, folderChanged);
        }
        var tempPath = SettingsPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(tempPath, JsonSerializer.SerializeToUtf8Bytes(this));
            File.Move(tempPath, SettingsPath, true);
        }
        finally
        {
            if (File.Exists(tempPath)) File.Delete(tempPath);
        }
    }
}

internal sealed record Receipt(string FullPath, DateTimeOffset ReceivedAt, long? Bytes)
{
    [JsonIgnore]
    public string Name => DisplayText.Plain(Path.GetFileName(FullPath));

    [JsonIgnore]
    public string Details
    {
        get
        {
            var local = ReceivedAt.ToLocalTime();
            var today = DateTime.Today;
            var date = local.Date == today ? $"今天 {local:HH:mm}" :
                local.Date == today.AddDays(-1) ? $"昨天 {local:HH:mm}" :
                local.ToString("M月d日 HH:mm", CultureInfo.InvariantCulture);
            return Bytes is null ? date : $"{FormatBytes(Bytes.Value)}  ·  {date}";
        }
    }

    [JsonIgnore]
    public string Extension => FileKind.Label(FullPath);

    [JsonIgnore]
    public string Kind => FileKind.Of(FullPath);

    internal static string FormatBytes(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024L * 1024 => $"{bytes / 1024d:0.#} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024d * 1024):0.#} MB",
        _ => $"{bytes / (1024d * 1024 * 1024):0.##} GB"
    };
}

/// <summary>Coarse file categories used only for the tinted file-type tiles.</summary>
internal static class FileKind
{
    private static readonly Dictionary<string, string> Map = new(StringComparer.OrdinalIgnoreCase)
    {
        [".jpg"] = "image", [".jpeg"] = "image", [".png"] = "image", [".gif"] = "image", [".heic"] = "image",
        [".heif"] = "image", [".webp"] = "image", [".bmp"] = "image", [".tif"] = "image", [".tiff"] = "image",
        [".dng"] = "image", [".mov"] = "video", [".mp4"] = "video", [".m4v"] = "video", [".avi"] = "video",
        [".mkv"] = "video", [".hevc"] = "video", [".mp3"] = "audio", [".m4a"] = "audio", [".wav"] = "audio",
        [".aac"] = "audio", [".flac"] = "audio", [".pdf"] = "doc", [".doc"] = "doc", [".docx"] = "doc",
        [".txt"] = "doc", [".md"] = "doc", [".rtf"] = "doc", [".pages"] = "doc", [".xls"] = "doc",
        [".xlsx"] = "doc", [".ppt"] = "doc", [".pptx"] = "doc", [".key"] = "doc", [".numbers"] = "doc",
        [".zip"] = "archive", [".7z"] = "archive", [".rar"] = "archive", [".gz"] = "archive", [".tar"] = "archive"
    };

    public static string Of(string path) => Map.TryGetValue(Path.GetExtension(path), out var kind) ? kind : "other";

    public static string Label(string path)
    {
        var ext = Path.GetExtension(path).TrimStart('.');
        return ext.Length is 0 or > 4 ? "FILE" : ext.ToUpperInvariant();
    }
}

internal static class DisplayText
{
    public static string Plain(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var result = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
                result.Append('·');
            else
                result.Append(rune.ToString());
        }
        return result.ToString();
    }
}
