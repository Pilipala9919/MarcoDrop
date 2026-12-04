/* SPDX-License-Identifier: GPL-3.0-only */
#include "../../drivers/ax101/board_policy.h"
#include "../../drivers/ax101/discovery_lease.h"
#include <assert.h>
#include <stdio.h>

static MarcoInitState fixture(void)
{
    MarcoInitState s = {0};
    unsigned i;
    s.nvmReady=s.initComplete=s.nvmLar=s.currentMccReady=1;
    s.submitted=s.acknowledged=MarcoInitCommandCount;
    s.macSkuFlags=15; s.txChains=s.rxChains=3; s.allowedTxAntennas=1;
    s.regulatory.channelCount=51; s.regulatory.country=0x434eu; s.regulatory.source=2;
    s.verifiedDeviceEffectiveDomain=0x434eu;
    s.regulatory.capabilities=8;
    for (i=0; i<MarcoBoardChannelCount; ++i) {
        s.boardChannels.flags[i]=0x070b;
        s.regionChannels.flags[i]=0x0709;
    }
    return s;
}

static void restricted(uint32_t boardFlags, uint32_t firmwareFlags)
{
    MarcoInitState s=fixture(); MarcoBoardPolicy p;
    s.boardChannels.flags[3]=boardFlags; s.regionChannels.flags[3]=firmwareFlags;
    assert(MarcoBoardPolicyBuild(&s,23,1,1,&p));
    assert(!MarcoAwdlPhyPermitted(&p.active,44) && !MarcoAwdlPhyPermittedClass(&p.active,44,128));
    assert(MarcoAwdlPhyPermittedClass(&p.active,149,128));
}

int main(void)
{
    MarcoInitState s=fixture();
    MarcoBoardPolicy p;
    unsigned i;
    assert(MarcoBoardPolicyBuild(&s,45,1,1,&p));
    assert(MarcoAwdlPhyPermitted(&p.active,6) && MarcoAwdlPhyPermitted(&p.receive,44));
    assert(p.active.rxAntennaMask==1 && p.active.generation==45);
    assert(MarcoAwdlPhyPermittedClass(&p.active,44,128) && MarcoAwdlPhyPermittedClass(&p.active,149,128));
    assert(!MarcoAwdlPhyPermitted(&p.active,48+4));
    restricted(0x070b,0x0701); /* no active initiation */
    restricted(0x0709,0x0709); /* board forbids independent operation */
    restricted(0x070b,0x0719); /* DFS */
    restricted(0x072b,0x0709); /* indoor condition unknown */
    restricted(0x070b,0x0741); /* conditional GO cannot grant AWDL */
    restricted(0x070b,0x0789); /* no spreading protocol */
    restricted(0x070b,0x1000709); /* unknown high flag */
    for (i=1;i<9;++i) {
        s=fixture(); s.regionChannels.flags[i]&=~1024u;
        assert(MarcoBoardPolicyBuild(&s,8,3,1,&p));
        assert(!MarcoAwdlPhyPermittedClass(&p.active,i<=4?44:149,128));
        assert(MarcoAwdlPhyPermitted(&p.active,MarcoBoardChannel(i)));
    }
    s=fixture(); assert(MarcoBoardPolicyBuild(&s,1,3,0,&p));
    assert(MarcoAwdlPhyPermitted(&p.receive,6) && !MarcoAwdlPhyPermitted(&p.active,6));
    s.regulatory.geo=1; assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
    assert(MarcoAwdlPhyPermitted(&p.active,6) && !MarcoAwdlPhyPermitted(&p.active,44));
    s.regulatory.country=0x3030; assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
    assert(!MarcoAwdlPhyPermitted(&p.active,6));
    /* P1 regulatory country & firmware MCC source gating:
     * Default-deny unproven firmware sources (ME=1, DEFAULT=7, MCC_API=9, WIFI=5, OLD_FW=0,
     * 3G_LTE=3/4, RESERVED=6, UNINITIALIZED=8); ONLY BIOS=2 with CN (0x434E) opens active. */
    {
        static const uint32_t badCountries[] = { 0x4150u, 0x4555u, 0x5a5au, 0x3132u, 0x0001434eu };
        static const uint32_t untrustedSources[] = { 0u, 1u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u };
        size_t ci, si;
        for (ci = 0; ci < sizeof(badCountries) / sizeof(badCountries[0]); ++ci) {
            s = fixture(); s.regulatory.country = badCountries[ci]; s.regulatory.source = MarcoMccSourceBios;
            assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
            assert(MarcoAwdlPhyPermitted(&p.receive,6) && !MarcoAwdlPhyPermitted(&p.active,6) && !MarcoAwdlPhyPermitted(&p.active,44));
            s = fixture(); s.regulatory.country = badCountries[ci]; s.regulatory.source = MarcoMccSourceMe;
            assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
            assert(MarcoAwdlPhyPermitted(&p.receive,6) && !MarcoAwdlPhyPermitted(&p.active,6) && !MarcoAwdlPhyPermitted(&p.active,44));
        }
        s = fixture(); s.regulatory.country = 0x5553u; s.regulatory.source = MarcoMccSourceBios; /* US from BIOS WRDD: untrusted */
        assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
        assert(MarcoAwdlPhyPermitted(&p.receive,6) && !MarcoAwdlPhyPermitted(&p.active,6));
        /* Missing or contradictory verifiedDeviceEffectiveDomain MUST keep active gate CLOSED even for CN/BIOS(2)! */
        s = fixture(); s.verifiedDeviceEffectiveDomain = 0u;
        assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
        assert(MarcoAwdlPhyPermitted(&p.receive,6) && !MarcoAwdlPhyPermitted(&p.active,6) && !MarcoAwdlPhyPermitted(&p.active,44));
        s = fixture(); s.verifiedDeviceEffectiveDomain = 0x5553u;
        assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
        assert(MarcoAwdlPhyPermitted(&p.receive,6) && !MarcoAwdlPhyPermitted(&p.active,6) && !MarcoAwdlPhyPermitted(&p.active,44));
        /* Every unproven firmware source (including ME=1, DEFAULT=7, MCC_API=9, WIFI=5) keeps active gate CLOSED even for US or CN! */
        for (si = 0; si < sizeof(untrustedSources) / sizeof(untrustedSources[0]); ++si) {
            s = fixture(); s.regulatory.country = 0x5553u; s.regulatory.source = untrustedSources[si];
            assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
            assert(MarcoAwdlPhyPermitted(&p.receive,6) && !MarcoAwdlPhyPermitted(&p.active,6));
            s = fixture(); s.regulatory.country = 0x434eu; s.regulatory.source = untrustedSources[si];
            assert(MarcoBoardPolicyBuild(&s,3,3,1,&p));
            assert(MarcoAwdlPhyPermitted(&p.receive,6) && !MarcoAwdlPhyPermitted(&p.active,6));
        }
    }
    s=fixture(); s.regulatory.capabilities=0x10; /* v5 uses v1 bit 3, not v2 bit 4 */
    assert(MarcoBoardPolicyBuild(&s,4,3,1,&p) && !MarcoAwdlPhyPermittedClass(&p.active,44,128));
    s=fixture(); s.macSkuFlags=1; assert(MarcoBoardPolicyBuild(&s,4,3,1,&p));
    assert(!MarcoAwdlPhyPermitted(&p.receive,149) && MarcoAwdlPhyPermitted(&p.active,6));
    s.regulatoryStale=1; assert(!MarcoBoardPolicyBuild(&s,4,3,1,&p) && !p.active.generation && !p.receive.generation);
    s=fixture(); assert(!MarcoBoardPolicyBuild(&s,0,3,1,&p) && !MarcoBoardPolicyBuild(&s,4,4,1,&p));
    s = fixture();
    MarcoBoardPolicyRevoke(&p);
    assert(!MarcoAwdlPhyPermitted(&p.receive,44) && !MarcoAwdlPhyPermitted(&p.active,6));
    /* Plan B (MarcoTxPolicyFirmwareLarCh6):
     * - Same 00/DEFAULT(7) input: txPolicy=0 -> no active; txPolicy=1 -> ch 6 active ONLY (no 44/149, no 80 MHz active).
     * - Rejects ZZ / 0 / AP(0x4150) and sources UNINITIALIZED(8) / RESERVED(6) / 10.
     * - Rejects ch 6 missing Active, Radar/Indoor on FW, or missing Ibss on NVM. */
    {
        static const uint32_t badLarCountries[] = { 0x5a5au, 0u, 0x4150u, 0x4555u, 0x0001434eu };
        static const uint32_t badLarSources[] = { 6u, 8u, 10u };
        size_t li;

        s = fixture();
        s.verifiedDeviceEffectiveDomain = 0u;
        s.regulatory.country = MARCO_MCC_WORLD_00;
        s.regulatory.source = MarcoMccSourceDefault;
        s.regulatory.geo = 0u;
        s.regulatory.capabilities = 8u;
        s.boardChannels.flags[0] = 0x034bu;
        s.regionChannels.flags[0] = 0x034bu;
        s.txPolicy = MarcoTxPolicyVerifiedDomain;
        assert(MarcoBoardPolicyBuild(&s, 50, 1, 1, &p));
        assert(!MarcoAwdlPhyPermitted(&p.active, 6) && !MarcoAwdlPhyPermitted(&p.active, 44) && !MarcoAwdlPhyPermitted(&p.active, 149));

        s.txPolicy = MarcoTxPolicyFirmwareLarCh6;
        assert(MarcoBoardPolicyBuild(&s, 51, 1, 1, &p));
        assert(MarcoAwdlPhyPermitted(&p.active, 6));
        assert(!MarcoAwdlPhyPermitted(&p.active, 44) && !MarcoAwdlPhyPermitted(&p.active, 149));
        assert(!MarcoAwdlPhyPermittedClass(&p.active, 44, 128) && !MarcoAwdlPhyPermittedClass(&p.active, 149, 128));
        assert(MarcoAwdlPhyPermitted(&p.receive, 44) && MarcoAwdlPhyPermitted(&p.receive, 149));

        for (li = 0; li < sizeof(badLarCountries) / sizeof(badLarCountries[0]); ++li) {
            s = fixture();
            s.txPolicy = MarcoTxPolicyFirmwareLarCh6;
            s.verifiedDeviceEffectiveDomain = 0u;
            s.regulatory.country = badLarCountries[li];
            s.regulatory.source = MarcoMccSourceDefault;
            assert(MarcoBoardPolicyBuild(&s, 52 + li, 1, 1, &p));
            assert(MarcoAwdlPhyPermitted(&p.receive, 6) && !MarcoAwdlPhyPermitted(&p.active, 6));
        }
        for (li = 0; li < sizeof(badLarSources) / sizeof(badLarSources[0]); ++li) {
            s = fixture();
            s.txPolicy = MarcoTxPolicyFirmwareLarCh6;
            s.verifiedDeviceEffectiveDomain = 0u;
            s.regulatory.country = MARCO_MCC_WORLD_00;
            s.regulatory.source = badLarSources[li];
            assert(MarcoBoardPolicyBuild(&s, 60 + li, 1, 1, &p));
            assert(MarcoAwdlPhyPermitted(&p.receive, 6) && !MarcoAwdlPhyPermitted(&p.active, 6));
        }

        /* Ch 6 missing Active (0x0301), Radar (0x031b), Indoor (0x032b), or NVM missing Ibss (0x0309) */
        s = fixture(); s.txPolicy = MarcoTxPolicyFirmwareLarCh6; s.verifiedDeviceEffectiveDomain = 0u;
        s.regulatory.country = MARCO_MCC_WORLD_00; s.regulatory.source = MarcoMccSourceDefault;
        s.regionChannels.flags[0] = 0x0301u;
        assert(MarcoBoardPolicyBuild(&s, 65, 1, 1, &p) && !MarcoAwdlPhyPermitted(&p.active, 6));

        s.regionChannels.flags[0] = 0x031bu; /* Radar */
        assert(MarcoBoardPolicyBuild(&s, 66, 1, 1, &p) && !MarcoAwdlPhyPermitted(&p.active, 6));

        s.regionChannels.flags[0] = 0x032bu; /* Indoor */
        assert(MarcoBoardPolicyBuild(&s, 67, 1, 1, &p) && !MarcoAwdlPhyPermitted(&p.active, 6));

        s.regionChannels.flags[0] = 0x034bu;
        s.boardChannels.flags[0] = 0x0309u; /* NVM lacks Ibss */
        assert(MarcoBoardPolicyBuild(&s, 68, 1, 1, &p) && !MarcoAwdlPhyPermitted(&p.active, 6));

        /* FirmwareLarAuto (txPolicy=2):
         * - Cold-boot '00' with passive 5 GHz (0x0761 / 0x0741): Ch 6 active, 44/149 receive-only.
         * - Firmware LAR 'CN' with Geo=1, raw NVM 0x0761/0x0741, LAR 0x0769/0x0749, caps=0x3B:
         *   Ch 6 (20 MHz), Ch 44 (20/80 MHz), and Ch 149 (20/80 MHz) all active!
         * - Radar (0x10) on any 5 GHz subchannel blocks active TX and 80 MHz on that block. */
        s = fixture();
        s.txPolicy = MarcoTxPolicyFirmwareLarAuto;
        s.verifiedDeviceEffectiveDomain = 0u;
        s.regulatory.country = MARCO_MCC_WORLD_00;
        s.regulatory.source = MarcoMccSourceDefault;
        s.regulatory.geo = 1u;
        s.regulatory.capabilities = 0x3bu;
        s.boardChannels.flags[0] = 0x034bu;
        s.regionChannels.flags[0] = 0x034bu;
        for (li = 1u; li <= 4u; ++li) {
            s.boardChannels.flags[li] = 0x0761u;
            s.regionChannels.flags[li] = 0x0761u;
        }
        for (li = 5u; li <= 8u; ++li) {
            s.boardChannels.flags[li] = 0x0741u;
            s.regionChannels.flags[li] = 0x0741u;
        }
        assert(MarcoBoardPolicyBuild(&s, 70, 1, 1, &p));
        assert(MarcoAwdlPhyPermitted(&p.active, 6));
        assert(!MarcoAwdlPhyPermitted(&p.active, 44) && !MarcoAwdlPhyPermitted(&p.active, 149));
        assert(MarcoAwdlPhyPermitted(&p.receive, 44) && MarcoAwdlPhyPermitted(&p.receive, 149));

        s.regulatory.country = MARCO_MCC_CHINA_CN;
        s.regulatory.source = MarcoMccSourceWifi;
        for (li = 1u; li <= 4u; ++li) s.regionChannels.flags[li] = 0x0769u;
        for (li = 5u; li <= 8u; ++li) s.regionChannels.flags[li] = 0x0749u;
        assert(MarcoBoardPolicyBuild(&s, 71, 1, 1, &p));
        assert(MarcoAwdlPhyPermitted(&p.active, 6));
        assert(MarcoAwdlPhyPermitted(&p.active, 44) && MarcoAwdlPhyPermittedClass(&p.active, 44, 128));
        assert(MarcoAwdlPhyPermitted(&p.active, 149) && MarcoAwdlPhyPermittedClass(&p.active, 149, 128));

        s.regionChannels.flags[3] |= 0x10u; /* Radar on Ch 44 */
        assert(MarcoBoardPolicyBuild(&s, 72, 1, 1, &p));
        assert(!MarcoAwdlPhyPermitted(&p.active, 44) && !MarcoAwdlPhyPermittedClass(&p.active, 44, 128));
        assert(MarcoAwdlPhyPermitted(&p.active, 149) && MarcoAwdlPhyPermittedClass(&p.active, 149, 128));
    }
    {
        MarcoDiscoveryState lease={0}; uint64_t a,b,deadline;
        assert(MarcoLeaseRenew(&lease,5,1,10)==MarcoRenewStale);
        MarcoLeaseStart(&lease,9); a=lease.fileEpoch;
        assert(MarcoLeaseRenew(&lease,5,a,10)==MarcoRenewOk);
        deadline=MarcoLeaseUntil(&lease,9,10);
        assert(deadline==100000010 && !MarcoLeaseUntil(&lease,8,10));
        assert(MarcoLeaseCanPublish(&lease,9,10,deadline) && !MarcoLeaseCanPublish(&lease,9,10,deadline+1));
        assert(!MarcoLeaseCanPublish(&lease,9,10,10) && !MarcoLeaseCanPublish(&lease,9,deadline,deadline));
        assert(MarcoLeaseRenew(&lease,6,a,deadline-1)==MarcoRenewBusy);
        assert(MarcoLeaseRenew(&lease,6,a,deadline)==MarcoRenewOk);
        MarcoLeaseClose(&lease,5);
        assert(MarcoLeaseCanPublish(&lease,9,deadline,deadline+12));
        /* A ready descriptor can be staged before cleanup. The exact final
         * doorbell gate must evaluate the current lock-held lease again. */
        assert(MarcoLeaseUntil(&lease,9,deadline));
        MarcoLeaseClose(&lease,6);
        assert(!MarcoLeaseCanPublish(&lease,9,deadline,deadline+12));
        assert(MarcoLeaseRenew(&lease,7,a,deadline)==MarcoRenewOk);
        /* Process stalled with its handle open. At expiry the final gate
         * and lease query refuse it without a timer callback or cleanup. */
        assert(!MarcoLeaseUntil(&lease,9,deadline+100000000));
        assert(!MarcoLeaseCanPublish(&lease,9,deadline+100000000,deadline+100000001));
        MarcoLeaseStop(&lease);
        assert(MarcoLeaseRenew(&lease,7,a,deadline)==MarcoRenewStale);
        MarcoLeaseStart(&lease,0); /* D0 cancellation won a race with late startup */
        assert(!lease.generation && !MarcoLeaseCanPublish(&lease,9,deadline,deadline+1));
        MarcoLeaseStop(&lease); MarcoLeaseStart(&lease,10); b=lease.fileEpoch;
        assert(a!=b && MarcoLeaseRenew(&lease,5,a,0)==MarcoRenewStale);
        assert(MarcoLeaseRenew(&lease,5,b,0)==MarcoRenewOk && !MarcoLeaseCanPublish(&lease,9,0,1));
        assert(MarcoLeaseRenew(&lease,5,b,UINT64_MAX)==MarcoRenewOverflow);
        lease.fileEpoch=UINT64_MAX; MarcoLeaseStart(&lease,11);
        assert(!lease.generation && !lease.until);
    }
    puts("AX101 social-channel NVM/MCC, board/SKU/PHY width, passive/active and revocation checks passed.");
    return 0;
}
