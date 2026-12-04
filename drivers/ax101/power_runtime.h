/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "firmware_layout.h"

/* Fixed SoF/HR API 89 device-wide runtime settings. Firmware retains
 * responsibility for thermal backoff and CT-kill; the host never changes
 * a temperature, trip, BIOS power budget or country. Intel, Linux v6.12:
 * mvm/fw.c:iwl_mvm_up; mvm/tt.c:{iwl_mvm_send_temp_report_ths_cmd,
 * iwl_mvm_get_temp}; mvm/power.c:iwl_mvm_power_update_device. */
typedef enum MarcoPowerPhase {
    MarcoPowerIdle, MarcoPowerThermal, MarcoPowerAwake, MarcoPowerReadTemperature,
    MarcoPowerReady, MarcoPowerFault
} MarcoPowerPhase;

typedef struct MarcoPowerRuntime {
    uint64_t generation;
    MarcoPowerPhase phase;
    int32_t temperatureC;
    uint8_t sequence, waiting, hasSequence, hasTemperature;
} MarcoPowerRuntime;

typedef struct MarcoPowerCommand {
    uint16_t length;
    uint8_t wire[28];
} MarcoPowerCommand;

static inline int MarcoPowerBegin(MarcoPowerRuntime *s, const MarcoAx101FirmwareLayout *fw, uint64_t generation)
{
    if (!s || s->phase != MarcoPowerIdle || s->generation || !generation || !fw ||
        fw->versionMinor != 0x6b44fa0bu || !fw->hasBtCapabilityWord || !fw->hasCdbCapabilityWord ||
        !fw->fwCtKill || !fw->fwTempThresholds || fw->ctdpSupport || !fw->setLtrGen2 ||
        fw->tempThresholdVersion != 1 || fw->devicePowerVersion != 7 ||
        fw->ctKillNotificationVersion != 2 || fw->dtsVersion != 1 || fw->dtsResponse != 1) return 0;
    s->generation = generation;
    s->phase = MarcoPowerThermal;
    return 1;
}

static inline int MarcoPowerNext(MarcoPowerRuntime *s, unsigned sequence, MarcoPowerCommand *c)
{
    if (!c) return 0;
    memset(c, 0, sizeof(*c));
    if (!s || !s->generation || s->waiting || sequence > UINT8_MAX ||
        (s->hasSequence && sequence == s->sequence)) return 0;
    switch (s->phase) {
    case MarcoPowerThermal:
        /* No userspace thermal sensors/trips registered. An empty threshold
         * table transfers thermal management to capable Intel firmware. */
        c->wire[0] = c->wire[1] = 4; c->length = 28;
        break;
    case MarcoPowerAwake:
        /* Continuous awake during this bounded D0 session. The unverified
         * optional platform 32 kHz clock is never selected. */
        c->wire[0] = 0x77; c->wire[1] = 1; c->length = 12;
        break;
    case MarcoPowerReadTemperature:
        /* The wide v1 request has no payload. It returns a signed Celsius
         * reading in its own command reply, not in an asynchronous event. */
        c->wire[1] = 4; c->length = 8;
        break;
    default: return 0;
    }
    c->wire[4] = (uint8_t)(c->length - 8);
    c->wire[2] = (uint8_t)sequence;
    s->sequence = (uint8_t)sequence;
    s->hasSequence = s->waiting = 1;
    return 1;
}

/* A truncated or future CT-kill notification should still stop this radio.
 * Do not match a solicited reply or a packet on a different RX queue. */
static inline int MarcoPowerCtKill(const uint8_t *rx, size_t capacity)
{
    return rx && capacity >= 8 && !(MarcoAx101AliveLe32(rx) & 0x003f0000u) &&
        rx[4] == 0xfe && rx[5] == 4 && (rx[7] & 0x80);
}

static inline int MarcoPowerFaulted(MarcoPowerRuntime *s)
{
    s->phase = MarcoPowerFault;
    s->waiting = 0;
    return -1;
}

static inline int MarcoPowerCompleteRx(MarcoPowerRuntime *s, uint64_t generation,
    const uint8_t *rx, size_t capacity)
{
    uint32_t flags, length;
    uint8_t expected;
    if (!s || !s->generation) return 0;
    if (s->generation != generation || MarcoPowerCtKill(rx,capacity)) return MarcoPowerFaulted(s);
    if (!s->waiting || !rx || capacity < 8) return 0;
    flags = MarcoAx101AliveLe32(rx); length = flags & 0x3fffu;
    if (flags & 0x003f0000u) return 0;
    if (rx[4] == 2 && rx[5] <= 1 && length >= 4 && length <= capacity - 4)
        return MarcoPowerFaulted(s);
    if (MarcoAx101AliveLe16(rx + 6) != s->sequence) return 0;
    expected = s->phase == MarcoPowerThermal ? 4 : s->phase == MarcoPowerAwake ? 0x77 : 0;
    if (rx[4] != expected || (s->phase == MarcoPowerAwake ? rx[5] > 1 : rx[5] != 4) ||
        length > capacity - 4) return MarcoPowerFaulted(s);
    if (s->phase == MarcoPowerReadTemperature) {
        uint32_t sample;
        if (length != 8) return MarcoPowerFaulted(s);
        sample = MarcoAx101AliveLe32(rx + 8);
        memcpy(&s->temperatureC, &sample, sizeof(sample));
        s->hasTemperature = 1;
        s->phase = MarcoPowerReady;
    } else {
        if (length != 4 && (length != 8 || MarcoAx101AliveLe32(rx + 8))) return MarcoPowerFaulted(s);
        s->phase = s->phase == MarcoPowerThermal ? MarcoPowerAwake : MarcoPowerReadTemperature;
    }
    s->waiting = 0;
    return 1;
}
