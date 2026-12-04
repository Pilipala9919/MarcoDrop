using System.IO;

namespace MarcoDrop.Desktop;

internal sealed class Ax101ReceiveSession
{
    private ulong failedBinding;
    public bool Requested { get; private set; }

    public void SetRequested(bool requested)
    {
        if (Requested == requested) return;
        Requested = requested;
        failedBinding = 0;
    }

    public bool ObserveBinding(ulong binding)
    {
        if (failedBinding != binding) failedBinding = 0;
        return Requested && binding != 0 && !FailedFor(binding);
    }

    public bool FailedFor(ulong binding) => binding != 0 && binding == failedBinding;

    public async Task StartAsync(ulong binding, Func<ulong> currentBinding, Func<Task> startListener)
    {
        if (currentBinding() != binding || !ObserveBinding(binding))
            throw new IOException("AX101 对端已断开。");
        try
        {
            await startListener();
            if (!Requested || currentBinding() == 0)
                throw new IOException("AX101 对端已断开，正在等待新链路。");
        }
        catch
        {
            // A persistent bind or registration error should surface once for this
            // link. A new peer can start even when the old registration threw.
            if (Requested && currentBinding() == binding) failedBinding = binding;
            throw;
        }
    }
}
