using MarcoDrop.Discovery;

internal static class DiscoveryControlChecks
{
    private sealed class Lease : IAx101DiscoveryLease
    {
        public bool Online = true;
        public int Renewals, Closes;
        public bool Renew() { ++Renewals; return Online; }
        public void Dispose() { ++Closes; }
    }

    internal static void Run()
    {
        long clock = 0;
        int opens = 0;
        var first = new Lease();
        var second = new Lease();
        using var demand = new Ax101DiscoveryControl(() => ++opens switch { 1=>null, 2=>first, _=>second }, () => clock);
        demand.Tick(); demand.SetRequested(false);
        if (opens != 0) throw new Exception("Discovery opened without opt-in");
        demand.SetRequested(true); demand.Tick(); demand.SetRequested(true);
        if (opens != 1 || demand.HasAcknowledgedRequest) throw new Exception("Discovery retry unexpectedly flooded the control handle");
        clock = 5000; demand.Tick();
        if (opens != 2 || !demand.HasAcknowledgedRequest || first.Renewals != 1) throw new Exception("Failed to renew newly available device");
        clock = 10000; first.Online = false; demand.Tick();
        if (demand.HasAcknowledgedRequest || first.Closes != 1 || first.Renewals != 2) throw new Exception("Old D0 handle remained open");
        clock = 15000; demand.Tick();
        clock = 25000;
        if (demand.HasAcknowledgedRequest) throw new Exception("A stale acknowledgement was displayed as current");
        demand.SetRequested(false);
        clock = 25500; demand.Tick(); demand.Dispose(); demand.SetRequested(true); demand.Tick();
        if (opens != 3 || second.Renewals != 1 || second.Closes != 1) throw new Exception("Cancel/close leaked a lease");
        const string hw = @"PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11\";
        if (!Ax101DiscoveryControl.IsTarget(hw+"3&123&0&A3","MarcoDropAx101") ||
            !Ax101DiscoveryControl.IsTarget(hw+"3&123&0&A3","WUDFRd","MarcoDrop UMDF contributors") ||
            Ax101DiscoveryControl.IsTarget(hw+"3&123&0&A3","WUDFRd") ||
            Ax101DiscoveryControl.IsTarget(hw+"3&123&0&A3","WUDFRd","Microsoft") ||
            Ax101DiscoveryControl.IsTarget(hw+"3&123&0&A3","Netwtw14") ||
            Ax101DiscoveryControl.IsTarget(hw,"MarcoDropAx101") ||
            Ax101DiscoveryControl.IsTarget(hw+"X\\Y","MarcoDropAx101") ||
            Ax101DiscoveryControl.IsTarget(hw.Replace("0244","0050")+"1","MarcoDropAx101"))
            throw new Exception("Discovery control accepted an unrelated service or hardware identity");
        Console.WriteLine("AX101 desktop opt-in, target selection, expiry retry and handle release checks passed.");
    }
}
