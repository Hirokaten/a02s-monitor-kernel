#!/usr/bin/env python3
"""
HACKERPHONE patch 0014 - keep the SCC monitor capturing by pinning the radio awake.

PROBLEM (measured on device, 2026-12-25): patch 0013's /proc/hp_monstart does start the
native STA+MON (STA_MONITOR_SCC) monitor and it genuinely captures the whole channel -
but only in a burst right after association / while the STA radio is awake. When the
associated STA settles into firmware power-save (BMPS/IMPS), the radio dozes between its
AP's beacons and the monitor is starved: capture collapsed from 5381 frames/12s to a
trickle of 0-14. `iw dev wlan0 set power_save off` did NOT help (that cfg80211 path only
touches WMM/UAPSD, not the BMPS beacon-interval dozing prima actually uses).

FIX: when hp_monstart posts MON_START, also disable all three firmware power-save modes
exactly as the driver's own shutdown path does (wlan_hdd_main.c hdd_wlan_exit:
sme_DisablePowerSave x3 for IDLE/BEACON/UAPSD) so the radio stays fully awake and the
monitor keeps receiving the whole channel. Proven, no-callback SME calls; the enums and
sme_DisablePowerSave are already used in wlan_hdd_main.c so they are in scope.

TRADE-OFF: with power-save off the phone's Wi-Fi draws more power until the module is
reloaded (which restores PS) - acceptable for a lab capture tool. A future /proc/hp_monstop
could call hdd_enable_bmps_imps to restore on demand; not needed to stabilize capture.

CONFIDENCE: moderate-high. BMPS dozing is the most-supported cause of the trickle. If
volume still does not hold after this, the remaining suspect is the firmware promisc RX
filter being re-narrowed over time, which would need the monitor filter re-posted
periodically - a separate change, not this one.

Applied to wlan_hdd_main.c AFTER patch 0013 (anchors on 0013's "MON_START done" printk
inside hp_monstart_write). Idempotent; fails loudly if the anchor is not found exactly once.

Usage: python3 0014-hackerphone-monstart-pin-radio-awake.py <wlan_hdd_main.c>
"""
import sys

MARKER = "HACKERPHONE 0014"

OLD = (
    '   printk(KERN_ERR "HACKERPHONE_MONSTART: MON_START done chan=%d\\n", chan);\n'
    '   return count;'
)
NEW = (
    '   printk(KERN_ERR "HACKERPHONE_MONSTART: MON_START done chan=%d\\n", chan);\n'
    '   /* HACKERPHONE 0014: pin the radio awake so the SCC monitor keeps capturing the\n'
    '    * whole channel instead of trickling when the associated STA dozes in power-save.\n'
    '    * Mirrors the driver shutdown PS-disable (sme_DisablePowerSave x3, no callback). */\n'
    '   sme_DisablePowerSave(g_hp_ctx->hHal, ePMC_IDLE_MODE_POWER_SAVE);\n'
    '   sme_DisablePowerSave(g_hp_ctx->hHal, ePMC_BEACON_MODE_POWER_SAVE);\n'
    '   sme_DisablePowerSave(g_hp_ctx->hHal, ePMC_UAPSD_MODE_POWER_SAVE);\n'
    '   printk(KERN_ERR "HACKERPHONE_MONSTART: power-save disabled, radio pinned awake\\n");\n'
    '   return count;'
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0014-hackerphone-monstart-pin-radio-awake.py <wlan_hdd_main.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return
    if "HACKERPHONE 0013" not in src:
        sys.exit("FATAL: patch 0013 must be applied first (hp_monstart not found)")

    n = src.count(OLD)
    if n != 1:
        sys.exit("FATAL: anchor (MON_START done + return) found %d times (expected 1)" % n)
    src = src.replace(OLD, NEW, 1)

    if MARKER not in src:
        sys.exit("FATAL: marker missing after apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (monstart pin radio awake 0014): %s" % path)


if __name__ == "__main__":
    main()
