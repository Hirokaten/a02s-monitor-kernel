#!/usr/bin/env python3
"""
HACKERPHONE patch 0017 - TRANSPARENT monitor: make the STANDARD cfg80211 channel-set
auto-start the SCC firmware monitor, so real tools (airmon-ng / airodump-ng / tcpdump /
tshark) "just work" with NO /proc/hp_monstart poke and NO custom wrapper.

PROBLEM (verified in source + on device):
  __wlan_hdd_cfg80211_set_channel() (wlan_hdd_cfg80211.c) handles STA/P2P-CLIENT and
  SOFTAP/P2P-GO, then falls to a final `else` that returns -EINVAL "Invalid device mode"
  for everything else -> a MONITOR adapter's channel-set FAILS. And even when a monitor
  vif exists, nothing posts MON_START to firmware except the con_mode=4 handler (gated
  off in STA mode), so mon0 captures 0 frames. That is why we needed the manual
  /proc/hp_monstart. Standard tools don't know about that, so they never capture.

FIX (two files, one logical change):
  1) wlan_hdd_main.c: add a non-static helper hp_mon_autostart(pHddCtx, chan) that runs
     the exact proven MON_START sequence (ChannelNo=chan, full typeSubtypeBitmap,
     numOfMacFilters=0 = receive ALL, raw radiotap, state=MON_MODE_START, then
     wlan_hdd_mon_postMsg + wait). Inserted right before wlan_hdd_stop_mon() where every
     dependency (wlan_hdd_mon_postMsg, hdd_mon_post_msg_cb, hdd_request_*,
     WLAN_HDD_GET_MONITOR_CTX_PTR, MON_MODE_MSG_TIMEOUT) is already in scope. Self
     contained - does NOT depend on patch 0013's /proc hook.
  2) wlan_hdd_cfg80211.c: in __wlan_hdd_cfg80211_set_channel add an
     `else if (WLAN_HDD_MONITOR == device_mode)` branch (before the -EINVAL else) that
     calls hp_mon_autostart(pHddCtx, channel). So `iw dev monX set channel N`, and the
     nl80211 channel set that airmon-ng/airodump-ng issue, both succeed AND start capture.

Leaves the /proc/hp_monstart hook in place (manual override / scripts still work).
Does NOT touch injection (that path is separate). Idempotent; verifies BOTH files'
anchors before writing EITHER (atomic); fails loudly if any anchor is missing/duplicated.

Usage: python3 0017-hackerphone-transparent-monitor-setchannel.py <wlan_hdd_main.c> <wlan_hdd_cfg80211.c>
"""
import sys

MARKER = "HACKERPHONE 0017"

# ---- main.c: helper, inserted before wlan_hdd_stop_mon() ----
MAIN_ANCHOR = "int wlan_hdd_stop_mon(hdd_context_t *hdd_ctx, bool wait)"
MAIN_CODE = r"""/* HACKERPHONE 0017: auto-start the SCC firmware monitor from the STANDARD channel-set
 * path, so real tools (airmon-ng / airodump-ng / tcpdump) capture with NO /proc poke.
 * Same MON_START as /proc/hp_monstart (numOfMacFilters=0 = receive ALL + full bitmap),
 * but triggered transparently when cfg80211 set_channel targets the monitor iface. */
int hp_mon_autostart(hdd_context_t *pHddCtx, v_U8_t chan)
{
   hdd_adapter_t *mon;
   hdd_mon_ctx_t *mc;
   void *cookie;
   struct hdd_request *request;
   static const struct hdd_request_params rp = {
      .priv_size = 0,
      .timeout_ms = MON_MODE_MSG_TIMEOUT,
   };

   if (pHddCtx == NULL)
      return -ENODEV;
   if (chan < 1 || chan > 14)
      return -EINVAL;
   mon = hdd_get_adapter(pHddCtx, WLAN_HDD_MONITOR);
   if (mon == NULL)
      return -ENODEV;
   mc = WLAN_HDD_GET_MONITOR_CTX_PTR(mon);
   if (mc == NULL)
      return -ENODEV;
   mc->ChannelNo = chan;
   mc->ChannelBW = 20;
   mc->crcCheckEnabled = 1;
   mc->typeSubtypeBitmap = 0xFFFFFFFFFFFFULL; /* all mgmt+ctrl+data subtypes */
   mc->numOfMacFilters = 0;                   /* 0 = RECEIVE ALL PACKETS */
   mc->is80211to803ConReq = 0;                /* keep raw 802.11 (radiotap) */
   mon->dev->type = ARPHRD_IEEE80211_RADIOTAP;
   mc->state = MON_MODE_START;
   request = hdd_request_alloc(&rp);
   if (request == NULL)
      return -ENOMEM;
   cookie = hdd_request_cookie(request);
   printk(KERN_ERR "HACKERPHONE_0017: auto MON_START chan=%d (standard set_channel)\n", chan);
   if (VOS_STATUS_SUCCESS != wlan_hdd_mon_postMsg(cookie, mc, hdd_mon_post_msg_cb)) {
      printk(KERN_ERR "HACKERPHONE_0017: wlan_hdd_mon_postMsg FAILED\n");
      mc->state = MON_MODE_STOP;
      hdd_request_put(request);
      return -EIO;
   }
   hdd_request_wait_for_response(request);
   hdd_request_put(request);
   return 0;
}

"""

# ---- cfg80211.c: extern decl before the set_channel function ----
CFG_EXTERN_ANCHOR = ("static int __wlan_hdd_cfg80211_set_channel( struct wiphy *wiphy, "
                     "struct net_device *dev,")
CFG_EXTERN_NEW = ("extern int hp_mon_autostart(hdd_context_t *pHddCtx, v_U8_t chan); "
                  "/* HACKERPHONE 0017 */\n\n" + CFG_EXTERN_ANCHOR)

# ---- cfg80211.c: monitor branch before the final -EINVAL else ----
CFG_ELSE_OLD = (
    "    else\n"
    "    {\n"
    "        hddLog(VOS_TRACE_LEVEL_FATAL,\n"
    "               \"%s: Invalid device mode failed to set valid channel\", __func__);\n"
    "        return -EINVAL;\n"
    "    }"
)
CFG_ELSE_NEW = (
    "    else if (WLAN_HDD_MONITOR == pAdapter->device_mode)\n"
    "    {\n"
    "        /* HACKERPHONE 0017: a standard channel-set on the monitor iface starts the\n"
    "         * SCC firmware monitor, so airmon-ng/airodump-ng/tcpdump just work. */\n"
    "        hp_mon_autostart(pHddCtx, (v_U8_t)channel);\n"
    "    }\n"
    + CFG_ELSE_OLD
)


def count_or_die(src, needle, label):
    n = src.count(needle)
    if n != 1:
        sys.exit("FATAL: anchor %s found %d times (expected 1)" % (label, n))


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: 0017-...py <wlan_hdd_main.c> <wlan_hdd_cfg80211.c>")
    main_path, cfg_path = sys.argv[1], sys.argv[2]

    with open(main_path, "r", encoding="utf-8", errors="surrogateescape") as f:
        main_src = f.read()
    with open(cfg_path, "r", encoding="utf-8", errors="surrogateescape") as f:
        cfg_src = f.read()

    if MARKER in main_src and MARKER in cfg_src:
        print("ALREADY PATCHED (both files)")
        return

    # verify ALL anchors BEFORE writing anything (atomic)
    count_or_die(main_src, MAIN_ANCHOR, "main:wlan_hdd_stop_mon")
    count_or_die(cfg_src, CFG_EXTERN_ANCHOR, "cfg:set_channel-def")
    count_or_die(cfg_src, CFG_ELSE_OLD, "cfg:invalid-mode-else")

    main_new = main_src.replace(MAIN_ANCHOR, MAIN_CODE + MAIN_ANCHOR, 1)
    cfg_new = cfg_src.replace(CFG_EXTERN_ANCHOR, CFG_EXTERN_NEW, 1)
    cfg_new = cfg_new.replace(CFG_ELSE_OLD, CFG_ELSE_NEW, 1)

    if MARKER not in main_new or MARKER not in cfg_new:
        sys.exit("FATAL: marker missing after apply")

    with open(main_path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(main_new)
    with open(cfg_path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(cfg_new)
    print("PATCHED (transparent monitor set_channel 0017): main.c + cfg80211.c")


if __name__ == "__main__":
    main()
