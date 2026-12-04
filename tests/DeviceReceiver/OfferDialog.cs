using System.Diagnostics;
using System.Runtime.InteropServices;
using MarcoDrop.Protocol;

internal static class OfferDialog
{
    private const int Seconds = 15;
    private const int Yes = 6, No = 7;

    internal static async Task<string> DecideAsync(TransferOffer offer, CancellationToken lifetime)
    {
        long start = Stopwatch.GetTimestamp();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        deadline.CancelAfter(TimeSpan.FromSeconds(Seconds));
        var token = deadline.Token;
        try
        {
            int button = await Task.Run(() => Show(offer, start, token), token).WaitAsync(token);
            if (lifetime.IsCancellationRequested) return "canceled";
            if (token.IsCancellationRequested || SecondsLeft(start) <= 0) return "timeout";
            return button switch { Yes => "accept", No => "decline", _ => "closed" };
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return lifetime.IsCancellationRequested ? "canceled" : "timeout";
        }
        catch (Exception error) when (error is ExternalException or DllNotFoundException or EntryPointNotFoundException)
        {
            return "window-error";
        }
    }

    private static int SecondsLeft(long start) =>
        Seconds - (int)Stopwatch.GetElapsedTime(start).TotalSeconds;

    private static int Show(TransferOffer offer, long start, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        const uint allowClose = 0x0008, timer = 0x0800, yesAndNo = 0x0002 | 0x0004;
        const uint created = 0, timerTick = 4, clickButton = 0x0400 + 102, setElementText = 0x0400 + 108;
        const int footerElement = 2;
        int shownSeconds = SecondsLeft(start);
        if (shownSeconds <= 0) return No;
        string Footer(int seconds) => $"剩余 {seconds} 秒，超时自动拒绝。";
        var config = new DialogConfig
        {
            Size = (uint)Marshal.SizeOf<DialogConfig>(),
            Flags = allowClose | timer,
            Buttons = yesAndNo,
            DefaultButton = No,
            Title = "MarcoDrop · 实机收件确认",
            Instruction = $"允许来自“{offer.SenderName}”的 {offer.FileNames.Count} 个文件吗？",
            Content = string.Join("\n", offer.FileNames.Take(3)),
            ExpandedInfo = offer.FileNames.Count > 3 ? string.Join("\n", offer.FileNames.Skip(3)) : null,
            ExpandLabel = "显示其余文件",
            CollapseLabel = "收起其余文件",
            Footer = Footer(shownSeconds),
            Callback = (window, notice, _, _, _) =>
            {
                if (notice == created)
                {
                    const uint keepPositionAndSize = 0x0001 | 0x0002;
                    SetWindowPos(window, -1, 0, 0, 0, 0, keepPositionAndSize);
                }
                if (notice == created || notice == timerTick)
                {
                    int remaining = SecondsLeft(start);
                    if (token.IsCancellationRequested || remaining <= 0)
                        PostMessageW(window, clickButton, No, 0);
                    else if (remaining != shownSeconds)
                    {
                        shownSeconds = remaining;
                        SendMessageW(window, setElementText, footerElement, Footer(remaining));
                    }
                }
                return 0;
            },
        };
        int status = TaskDialogIndirect(ref config, out int result, 0, 0);
        if (status < 0) throw new ExternalException("Windows could not display the confirmation dialog.", status);
        return result;
    }

    private delegate int DialogCallback(nint window, uint notice, nuint wParam, nint lParam, nint data);

    // commctrl.h defines TASKDIALOGCONFIG with one-byte packing on both x86 and x64.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 1)]
    private struct DialogConfig
    {
        public uint Size;
        public nint Parent, Instance;
        public uint Flags, Buttons;
        public string? Title;
        public nint MainIcon;
        public string? Instruction, Content;
        public uint CustomButtonCount;
        public nint CustomButtons;
        public int DefaultButton;
        public uint RadioCount;
        public nint Radios;
        public int DefaultRadio;
        public string? Verification, ExpandedInfo, CollapseLabel, ExpandLabel;
        public nint FooterIcon;
        public string? Footer;
        public DialogCallback? Callback;
        public nint CallbackData;
        public uint Width;
    }

    [DllImport("comctl32.dll", ExactSpelling = true)]
    private static extern int TaskDialogIndirect(ref DialogConfig config, out int button, nint radio, nint verification);
    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern bool SetWindowPos(nint window, nint insertAfter, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern bool PostMessageW(nint window, uint message, nuint wParam, nint lParam);
    [DllImport("user32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern nint SendMessageW(nint window, uint message, nuint wParam, string text);
}
