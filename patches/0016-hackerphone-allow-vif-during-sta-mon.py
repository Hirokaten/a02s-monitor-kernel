#!/usr/bin/env python3
"""
HACKERPHONE patch 0016 - allow adding a vif while STA+MONITOR is active.

CONTEXT: patch 0015 widened the cfg80211 combo table to permit managed<=2 +
monitor<=1 (confirmed on device: `iw phy` shows total<=3). But on the real add
the prima HDD layer has its OWN hard guard in __wlan_hdd_add_virtual_intf()
(drivers/staging/prima/CORE/HDD/src/wlan_hdd_p2p.c): when concurrency_mode is
VOS_STA_MON it refuses ANY new interface -

    if (pHddCtx->concurrency_mode == VOS_STA_MON) {
        hddLog(... "STA + MONITOR mode is in progress, cannot add new interface");
        return ERR_PTR(-EINVAL);       // observed on device: iw add -> -22
    }

So after wlan0(STA)+mon0(monitor) are up, adding vif1 (the independent-attacker
self-STA whose MAC = target BSSID) is rejected here, blocking simultaneous
"independent deauth + capture". The sibling "two interfaces of same type"
check just above does NOT block a 2nd STATION (its condition excludes
WLAN_HDD_INFRA_STATION), so this VOS_STA_MON guard is the only HDD-level blocker.

THIS PATCH neutralises just that guard by making its condition always-false
(`if (0 && ...)`), leaving the log/return code in place but unreachable. Lets the
add proceed to hdd_open_adapter so the firmware actually attempts STA+STA+MON.
Whether the FIRMWARE then runs 3 concurrent vdevs (STA idle + spoof-STA + monitor)
or crashes is the on-air question (a 2-vif spoof+monitor hack crashed before, so
a firmware refusal/crash is a real possibility - that is the test).

Targets wlan_hdd_p2p.c ONLY (the __wlan_hdd_add_virtual_intf copy of the guard);
the identical-looking VOS_STA_MON guard in wlan_hdd_cfg80211.c belongs to the
CHANGE-interface path and is intentionally left alone. Whitespace-tolerant,
idempotent, FAILS LOUDLY if the exact add-path guard is not found uniquely.

Usage:
  python3 0016-hackerphone-allow-vif-during-sta-mon.py <wlan_hdd_p2p.c>
"""
import re
import sys

MARKER = "HACKERPHONE 0016"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0016-hackerphone-allow-vif-during-sta-mon.py <wlan_hdd_p2p.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    # Locate the add-path guard: the VOS_STA_MON `if` whose body logs
    # "cannot add new interface". Anchor on that unique log text, then patch the
    # nearest preceding `if (pHddCtx->concurrency_mode == VOS_STA_MON) {`.
    LOGTXT = "cannot add new interface"
    li = src.find(LOGTXT)
    if li < 0:
        sys.exit("FATAL: add-path guard log text not found")
    if src.find(LOGTXT, li + 1) >= 0:
        sys.exit("FATAL: add-path guard log text not unique")

    if_re = re.compile(
        r"if\s*\(\s*pHddCtx->concurrency_mode\s*==\s*VOS_STA_MON\s*\)\s*\{")
    # find the if-block that is the closest one BEFORE the log text
    matches = [m for m in if_re.finditer(src) if m.start() < li]
    if not matches:
        sys.exit("FATAL: VOS_STA_MON add-guard `if` not found before log text")
    m = matches[-1]
    # safety: the if must be reasonably close to the log (same block)
    if li - m.end() > 200:
        sys.exit("FATAL: nearest VOS_STA_MON `if` is too far from the log text")

    guard = m.group(0)
    newguard = ("if (0 /* " + MARKER + ": allow adding a vif during STA+MON "
                "(independent deauth + capture) */ && "
                "pHddCtx->concurrency_mode == VOS_STA_MON) {")
    src = src[:m.start()] + newguard + src[m.end():]

    if MARKER not in src:
        sys.exit("FATAL: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (allow-vif-during-sta-mon 0016): %s" % path)


if __name__ == "__main__":
    main()
