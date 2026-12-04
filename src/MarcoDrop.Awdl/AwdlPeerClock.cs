namespace MarcoDrop.Awdl;

/// <summary>Estimates the peer's advertised channel from the elapsed monotonic time since reception.</summary>
public static class AwdlPeerClock
{
    private const int SlotCount = 16;
    private const int WindowsPerSlot = 4;
    private const int PeriodTu = 16;
    private const long SlotMicroseconds = WindowsPerSlot * PeriodTu * 1024L;

    /// <summary>One complete advertised sequence is the supported prediction horizon.</summary>
    public const long MaxElapsedMicroseconds = SlotCount * SlotMicroseconds;

    /// <summary>
    /// Predicts the channel and time remaining in its slot. Channel zero denotes an unavailable
    /// slot. This estimate inherits the announcement's TU resolution and receive-time uncertainty.
    /// </summary>
    public static bool TryPredict(AwdlSchedule schedule, long elapsedMicroseconds,
        out AwdlChannel channel, out long timeToNextSlotMicroseconds)
    {
        channel = default;
        timeToNextSlotMicroseconds = 0;
        if (elapsedMicroseconds is < 0 or > MaxElapsedMicroseconds || schedule is null ||
            schedule.PeriodTu != PeriodTu || schedule.PresenceMode != WindowsPerSlot ||
            schedule.SlotDurationMicroseconds != SlotMicroseconds || schedule.Channels.Count != SlotCount ||
            schedule.DownCounterTu is < 1 or > WindowsPerSlot * PeriodTu)
            return false;

        // Four AWs name one slot. The 16-slot sequence divides the 16-bit counter cycle exactly.
        var announcedSlot = schedule.AwCounter / WindowsPerSlot;
        var sinceSlotStart = SlotMicroseconds - schedule.TimeToBoundaryMicroseconds + elapsedMicroseconds;
        var slot = (int)((announcedSlot + sinceSlotStart / SlotMicroseconds) % SlotCount);
        channel = schedule.Channels[slot];
        timeToNextSlotMicroseconds = SlotMicroseconds - sinceSlotStart % SlotMicroseconds;
        return true;
    }

    /// <summary>
    /// Finds the first positive part of one advertised slot on the fixed listen channel. Wait is
    /// relative to the supplied elapsed time and is zero when the peer already advertises that
    /// channel. The window ends at the earlier of the next slot and the prediction horizon.
    /// A numbered channel matches the same encoding and operating class. Legacy center-channel
    /// descriptions cannot identify the required primary channel reliably.
    /// </summary>
    public static bool TryFindListenWindow(AwdlSchedule schedule, long elapsedMicroseconds,
        AwdlChannel listenChannel, out long waitMicroseconds, out long durationMicroseconds)
    {
        waitMicroseconds = 0;
        durationMicroseconds = 0;
        if (listenChannel.Number == 0 || listenChannel.LegacyFlags.HasValue || listenChannel.OperatingClass == 0)
            return false;

        var cursor = elapsedMicroseconds;
        while (cursor < MaxElapsedMicroseconds && TryPredict(schedule, cursor, out var channel, out var toNext))
        {
            var duration = Math.Min(toNext, MaxElapsedMicroseconds - cursor);
            if (channel == listenChannel)
            {
                waitMicroseconds = cursor - elapsedMicroseconds;
                durationMicroseconds = duration;
                return true;
            }
            cursor += duration;
        }
        return false;
    }
}
