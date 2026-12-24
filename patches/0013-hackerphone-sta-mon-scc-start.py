#!/usr/bin/env python3
"""
HACKERPHONE patch 0013 - /proc/hp_monstart: start the NATIVE STA+MON (STA_MONITOR_SCC)
firmware monitor WHILE associated.

WHY: the chip/driver already has "connected STA + monitor on the same channel"
(STA_MONITOR_SCC). wlan_hdd_add_monitor_check() opens a WLAN_HDD_MONITOR adapter in
parallel with the one STA interface IFF sme_IsFeatureSupportedByFW(STA_MONITOR_SCC).
On this device adding mon0 while associated SUCCEEDS (no "No FW support" error), so the
firmware supports it. BUT the only thing that actually posts MON_START to firmware is
the con_mode=4 WE_CONFIGURE_MONITOR_MODE (MonitorModeConf) handler, and that handler is
gated `if (VOS_MONITOR_MODE != mode) return -EIO;` - so it refuses in STA mode. Hence
mon0 never captures (0 frames, default ChannelNo=1).

FIX: a tiny /proc/hp_monstart that replicates the MON_START post for the SCC monitor
adapter, WITHOUT the con_mode gate, with numOfMacFilters=0 ("RECEIVE ALL PACKETS") and
the full typeSubtypeBitmap (mgmt+ctrl+data), on the channel given in the write. If the
firmware honours MON_START concurrently with the STA session, mon0 captures the whole
channel WHILE wlan0 stays associated and able to inject/deauth = capture+inject on one
radio, internal chip only.

Usage on device (associated to NightCity ch3):
    iw dev wlan0 interface add mon0 type monitor ; ip link set mon0 up
    echo 3 > /proc/hp_monstart          # start SCC monitor on channel 3
    tcpdump -i mon0 ...                  # should now capture the whole channel

Reuses g_hp_ctx (patch 0007) and the driver's own wlan_hdd_mon_postMsg /
hdd_mon_post_msg_cb / hdd_request_* / WLAN_HDD_GET_MONITOR_CTX_PTR, all already in
wlan_hdd_main.c. Applied to wlan_hdd_main.c AFTER patch 0009 (needs g_hp_shoot_proc +
hp_shoot_fops + the proc init/exit hooks). Idempotent; fails loudly if an anchor is not
found exactly once.

Usage: python3 0013-hackerphone-sta-mon-scc-start.py <wlan_hdd_main.c>
"""
import sys

MARKER = "HACKERPHONE 0013"

# Inserted right before 0009's hp_shoot_fops definition. Raw string: real newlines stay
# newlines; typed \n stays backslash-n (correct for C printk), exactly like patch 0009.
CODE13 = r"""/* HACKERPHONE 0013: /proc/hp_monstart = start native STA+MON (STA_MONITOR_SCC)
 * firmware monitor while associated. Replicates the MonitorModeConf MON_START post
 * for the WLAN_HDD_MONITOR adapter WITHOUT the con_mode=4 gate, with
 * numOfMacFilters=0 (receive ALL) + full typeSubtypeBitmap, on the given channel.
 * echo <chan 1..14> > /proc/hp_monstart   (add mon0 + be associated first). */
static struct proc_dir_entry *g_hp_mon_proc = NULL;

static ssize_t hp_monstart_write(struct file *file, const char __user *ubuf,
                                 size_t count, loff_t *ppos)
{
   hdd_adapter_t *mon;
   hdd_mon_ctx_t *mc;
   char kb[8];
   int chan = 0, i, n;
   void *cookie;
   struct hdd_request *request;
   static const struct hdd_request_params rp = {
      .priv_size = 0,
      .timeout_ms = MON_MODE_MSG_TIMEOUT,
   };

   if (g_hp_ctx == NULL)
      return -ENODEV;
   n = (count < (sizeof(kb) - 1)) ? (int)count : (int)(sizeof(kb) - 1);
   if (copy_from_user(kb, ubuf, n))
      return -EFAULT;
   kb[n] = '\0';
   for (i = 0; i < n; i++) {
      if (kb[i] >= '0' && kb[i] <= '9')
         chan = chan * 10 + (kb[i] - '0');
      else
         break;
   }
   if (chan < 1 || chan > 14) {
      printk(KERN_ERR "HACKERPHONE_MONSTART: bad channel %d (echo 1..14)\n", chan);
      return -EINVAL;
   }
   mon = hdd_get_adapter(g_hp_ctx, WLAN_HDD_MONITOR);
   if (mon == NULL) {
      printk(KERN_ERR "HACKERPHONE_MONSTART: no monitor adapter - add mon0 first\n");
      return -ENODEV;
   }
   mc = WLAN_HDD_GET_MONITOR_CTX_PTR(mon);
   if (mc == NULL)
      return -ENODEV;
   mc->ChannelNo = (v_U8_t)chan;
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
   printk(KERN_ERR "HACKERPHONE_MONSTART: posting MON_START chan=%d bitmap=all filters=0\n",
          chan);
   if (VOS_STATUS_SUCCESS != wlan_hdd_mon_postMsg(cookie, mc, hdd_mon_post_msg_cb)) {
      printk(KERN_ERR "HACKERPHONE_MONSTART: wlan_hdd_mon_postMsg FAILED\n");
      mc->state = MON_MODE_STOP;
      hdd_request_put(request);
      return -EIO;
   }
   hdd_request_wait_for_response(request);
   hdd_request_put(request);
   printk(KERN_ERR "HACKERPHONE_MONSTART: MON_START done chan=%d\n", chan);
   return count;
}

static const struct file_operations hp_monstart_fops = {
   .owner = THIS_MODULE,
   .write = hp_monstart_write,
};

static const struct file_operations hp_shoot_fops = {"""

A1_OLD = "static const struct file_operations hp_shoot_fops = {"

INIT_OLD = (
    '   if (g_hp_shoot_proc == NULL) {\n'
    '      g_hp_shoot_proc = proc_create("hp_shoot", 0220, NULL, &hp_shoot_fops);\n'
    '      printk(KERN_ERR "HACKERPHONE_SHOOT: /proc/hp_shoot %s\\n",\n'
    '             g_hp_shoot_proc ? "created" : "FAILED");\n'
    '   }'
)
INIT_NEW = (
    INIT_OLD +
    '\n'
    '   if (g_hp_mon_proc == NULL) {\n'
    '      g_hp_mon_proc = proc_create("hp_monstart", 0220, NULL, &hp_monstart_fops);\n'
    '      printk(KERN_ERR "HACKERPHONE_MONSTART: /proc/hp_monstart %s\\n",\n'
    '             g_hp_mon_proc ? "created" : "FAILED");\n'
    '   }'
)

EXIT_OLD = (
    '   if (g_hp_shoot_proc != NULL) {\n'
    '      remove_proc_entry("hp_shoot", NULL);\n'
    '      g_hp_shoot_proc = NULL;\n'
    '   }'
)
EXIT_NEW = (
    EXIT_OLD +
    '\n'
    '   if (g_hp_mon_proc != NULL) {\n'
    '      remove_proc_entry("hp_monstart", NULL);\n'
    '      g_hp_mon_proc = NULL;\n'
    '   }'
)


def apply_once(src, old, new, label):
    n = src.count(old)
    if n != 1:
        sys.exit("FATAL: anchor %s found %d times (expected 1)" % (label, n))
    return src.replace(old, new, 1)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0013-hackerphone-sta-mon-scc-start.py <wlan_hdd_main.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return
    if "HACKERPHONE 0009" not in src:
        sys.exit("FATAL: patch 0009 must be applied first (hp_shoot not found)")

    src = apply_once(src, A1_OLD, CODE13, "A1(hp_shoot_fops)")
    src = apply_once(src, INIT_OLD, INIT_NEW, "INIT(hp_monstart create)")
    src = apply_once(src, EXIT_OLD, EXIT_NEW, "EXIT(hp_monstart remove)")

    if MARKER not in src:
        sys.exit("FATAL: marker missing after apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (sta-mon scc start 0013): %s" % path)


if __name__ == "__main__":
    main()
