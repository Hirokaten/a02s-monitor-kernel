#!/usr/bin/env python3
"""
HACKERPHONE patch 0015 - allow STA(x2) + MONITOR concurrently (combo table).

WHY: simultaneous "independent deauth + capture the resulting handshake" needs
THREE vifs on one radio at once:
  * wlan0  (managed, idle)      - the always-present primary
  * vif1   (managed, MAC=target BSSID) - the independent-attacker self-STA that
                                   makes the firmware radiate a BSSID-sourced
                                   deauth (proven: txCompleteStatus=1)
  * mon0   (monitor, SCC via /proc/hp_monstart) - captures the channel
The stock prima combo table forbids this. Its two combinations are:
  1) managed<=3, (IBSS|AP)<=1, P2P<=1, total<=3   -- but NO monitor
  2) STA<=1, monitor<=1, total<=2                 -- only ONE managed + monitor
So monitor + 2 managed (=3 ifaces) is rejected (observed: `iw ... add mon0`
returns rc=234 when wlan0+vif1 already exist). The firmware itself DOES radiate
a BSSID-spoofed deauth only when that BSSID is a self-STA (vif1), not our AP peer
(associated-source spoof returns txCompleteStatus=0 - firmware-locked). Hence the
3-vif independent path is the only avenue, and this gate is what blocks it.

THIS PATCH widens the STA+MON combination (`wlan_hdd_iface_sta_mon_limit` /
`wlan_hdd_iface_combination`): STATION limit .max 1 -> 2, and the combination's
.max_interfaces (WLAN_STA_AND_MON_INTERFACES, =2) -> 3. Result combo:
  STA<=2, monitor<=1, total<=3, 1 channel
which permits wlan0 + vif1 + mon0 all on ch3. Build-level change only; whether
the FIRMWARE actually honours STA+STA+MON concurrently is the on-air question the
flash test answers (it may still refuse a 3rd vif - then this is a clean no).

Whitespace-tolerant (prima mixes tabs/spaces here). Idempotent; FAILS LOUDLY if
an anchor is not found exactly as expected (never silently mis-patches).

Usage:
  python3 0015-hackerphone-combo-sta2-mon.py <wlan_hdd_cfg80211.c>
"""
import re
import sys

MARKER = "HACKERPHONE 0015"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0015-hackerphone-combo-sta2-mon.py <wlan_hdd_cfg80211.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    # --- 1) bump STATION .max 1 -> 2 inside wlan_hdd_iface_sta_mon_limit[] ---
    blk = re.search(
        r"wlan_hdd_iface_sta_mon_limit\s*\[\s*\]\s*=\s*\{.*?\}\s*;",
        src, re.DOTALL)
    if not blk:
        sys.exit("FATAL: wlan_hdd_iface_sta_mon_limit[] block not found")
    block = blk.group(0)

    # the STATION entry: .max = 1  then (whitespace)  .types = BIT(...STATION)
    sta_re = re.compile(
        r"(\.max\s*=\s*)1(\s*,\s*\.types\s*=\s*BIT\(\s*NL80211_IFTYPE_STATION\s*\))")
    newblock, n1 = sta_re.subn(
        r"\g<1>2 /* " + MARKER + r": STA<=2 for STA+STA+MON */\g<2>",
        block, count=1)
    if n1 != 1:
        sys.exit("FATAL: STATION .max=1 anchor not found in sta_mon_limit block")
    src = src.replace(block, newblock, 1)

    # --- 2) bump the combination's .max_interfaces for that limit set ---
    comb_re = re.compile(
        r"(\.limits\s*=\s*wlan_hdd_iface_sta_mon_limit\s*,.*?\.max_interfaces\s*=\s*)"
        r"WLAN_STA_AND_MON_INTERFACES",
        re.DOTALL)
    src, n2 = comb_re.subn(r"\g<1>3 /* " + MARKER + r" */", src, count=1)
    if n2 != 1:
        sys.exit("FATAL: sta_mon combination .max_interfaces anchor not found")

    if MARKER not in src:
        sys.exit("FATAL: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (combo-sta2-mon 0015): %s" % path)


if __name__ == "__main__":
    main()
