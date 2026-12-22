#!/usr/bin/env python3
"""
HACKERPHONE patch 0003 - make the prima monitor netdev TX-capable.

Problem found empirically (printk in both modes + qdisc counters): injected
frames never reach hdd_mon_hard_start_xmit. In VOS_STA_MON the monitor vif
(mon0) is ARPHRD_ETHER (type 1) with carrier=0, so frames die ABOVE the netdev
(qdisc sees 0 packets). __hdd_mon_open never brings the monitor TX side up.

This patch, applied to CORE/HDD/src/wlan_hdd_main.c:
  (1) sets the WLAN_HDD_MONITOR adapter netdev to ARPHRD_IEEE80211_RADIOTAP (803)
      so raw/injection sockets can push 802.11+radiotap frames into it, and
  (2) in __hdd_mon_open (VOS_STA_MON path) calls netif_carrier_on() +
      netif_tx_start_all_queues() so frames flow down to ndo_start_xmit
      (hdd_mon_hard_start_xmit, which patch 0002 forwards to the STA session).

Usage: python3 0003-hackerphone-mon-netdev-tx-enable.py <wlan_hdd_main.c>
Idempotent; fails loudly if an anchor is not found exactly once.
"""
import sys

MARKER = "HACKERPHONE 0003"

# (1) force radiotap type right after the monitor netdev_ops assignment
TYPE_ANCHOR = "         pAdapter->dev->netdev_ops = &wlan_mon_drv_ops;\n"
TYPE_ADD = (
    "         pAdapter->dev->netdev_ops = &wlan_mon_drv_ops;\n"
    "         /* HACKERPHONE 0003: real radiotap monitor (type 803) so injected\n"
    "          * 802.11 frames can be pushed into this netdev. */\n"
    "         pAdapter->dev->type = 803 /* ARPHRD_IEEE80211_RADIOTAP */;\n"
)

# (2) bring the monitor TX side up at the end of __hdd_mon_open (VOS_STA_MON path)
OPEN_ANCHOR = (
    "   /* Action frame registered in one adapter which will\n"
    "    * applicable to all interfaces\n"
    "    */\n"
    "    wlan_hdd_cfg80211_register_frames(pAdapter);\n"
    "\n"
    "   return 0;\n"
)
OPEN_ADD = (
    "   /* Action frame registered in one adapter which will\n"
    "    * applicable to all interfaces\n"
    "    */\n"
    "    wlan_hdd_cfg80211_register_frames(pAdapter);\n"
    "\n"
    "   /* HACKERPHONE 0003: activate the monitor netdev TX side so injected\n"
    "    * frames reach ndo_start_xmit instead of dying above the driver. */\n"
    "   netif_carrier_on(dev);\n"
    "   netif_tx_start_all_queues(dev);\n"
    "\n"
    "   return 0;\n"
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0003-hackerphone-mon-netdev-tx-enable.py <wlan_hdd_main.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED 0003: %s" % path)
        return

    if src.count(TYPE_ANCHOR) != 1:
        sys.exit("FATAL 0003: netdev_ops=&wlan_mon_drv_ops anchor found %d times (want 1)"
                 % src.count(TYPE_ANCHOR))
    if src.count(OPEN_ANCHOR) != 1:
        sys.exit("FATAL 0003: __hdd_mon_open tail anchor found %d times (want 1)"
                 % src.count(OPEN_ANCHOR))

    src = src.replace(TYPE_ANCHOR, TYPE_ADD, 1)
    src = src.replace(OPEN_ANCHOR, OPEN_ADD, 1)

    if MARKER not in src:
        sys.exit("FATAL 0003: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED 0003 (monitor netdev TX enable): %s" % path)


if __name__ == "__main__":
    main()
