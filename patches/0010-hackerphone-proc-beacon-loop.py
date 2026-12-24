#!/usr/bin/env python3
"""
HACKERPHONE patch 0010 - /proc/hp_beacon: ONE long ROC + in-kernel ~100ms beacon loop.

Patch 0009 (/proc/hp_shoot) proved a beacon frame transmits on air, but it only fires
4 frames inside a 2s ROC window: far too sparse for a Wi-Fi scanner to list it as a
network (real APs beacon ~10x/sec continuously). And hammering many short ROCs from
user space CRASHED the phone (overlapping remain-on-channel = re-entrancy).

This patch fixes both: a single write parks the channel with ONE long ROC and then an
in-kernel delayed_work re-injects the SAME frame every ~100ms for the whole hold - the
continuous cadence a scanner needs, with exactly one ROC (no overlap => no crash).

/proc/hp_beacon write format (identical to hp_shoot):
  byte0 = channel (1..14), rest = raw 802.11 beacon frame (>=24 bytes, NO radiotap).
A single-byte write (e.g. 0x00) STOPS an active beacon window early.
While a window is active a new frame-write returns -EBUSY (prevents overlapping ROCs);
stop first (1-byte write) or wait for the window to end.

Depends on patch 0009 (reuses g_hp_ctx, hp_find_session_adapter, sme_sendAction,
sme_RemainOnChannel, the proc init/exit hooks). Applied to the SAME file
(wlan_hdd_main.c) AFTER 0009.

Usage: python3 0010-hackerphone-proc-beacon-loop.py <wlan_hdd_main.c>
Idempotent; fails loudly if any anchor is not found exactly once.
"""
import sys

MARKER = "HACKERPHONE 0010"

# Inserted right before 0009's hp_shoot_fops definition. Raw string: real newlines stay
# newlines and typed \n stays backslash-n (correct for C printk), like patches 0007/0009.
CODE10 = r"""/* HACKERPHONE 0010: /proc/hp_beacon = ONE long ROC + in-kernel ~100ms beacon loop.
 * Gives an injected beacon the continuous cadence a scanner needs to list it as a
 * network, with exactly one remain-on-channel (no overlap => no crash).
 * Format: byte0 = channel (1..14), rest = raw 802.11 beacon frame (no radiotap).
 * A 1-byte write stops an active beacon; a frame-write while busy returns -EBUSY. */
static struct proc_dir_entry *g_hp_beacon_proc = NULL;

#define HP_BEACON_ROC_MS   8000      /* one long channel hold */
#define HP_BEACON_IVAL_MS  100       /* inject cadence ~ real AP beacon interval */
#define HP_BEACON_MAX      (HP_BEACON_ROC_MS / HP_BEACON_IVAL_MS)

struct hp_beacon {
   struct delayed_work dwork;
   tHalHandle hHal;
   v_U8_t *buf;
   v_U32_t len;
   v_U8_t sessionId;
   int fired;
   int max;
};

static struct hp_beacon *g_hp_beacon = NULL;   /* active window, NULL when idle */

static eHalStatus hp_beacon_roc_cb(tHalHandle hHal, void *pCtx, eHalStatus status)
{
   printk(KERN_ERR "HACKERPHONE_BEACON: ROC ready cb status=%d\n", (int)status);
   return eHAL_STATUS_SUCCESS;
}

static void hp_beacon_worker(struct work_struct *w)
{
   struct hp_beacon *b = container_of(to_delayed_work(w), struct hp_beacon, dwork);
   eHalStatus st;
   if (g_hp_beacon != b) {          /* stopped or replaced: self-free and exit */
      kfree(b->buf);
      kfree(b);
      return;
   }
   st = sme_sendAction(b->hHal, b->sessionId, b->buf, b->len, 0, 0);
   if ((b->fired % 20) == 0)        /* log ~every 2s, not every 100ms */
      printk(KERN_ERR "HACKERPHONE_BEACON: beat #%d sme_sendAction=%d len=%u\n",
             b->fired, (int)st, (unsigned int)b->len);
   b->fired++;
   if (b->fired < b->max) {
      schedule_delayed_work(&b->dwork, msecs_to_jiffies(HP_BEACON_IVAL_MS));
      return;
   }
   printk(KERN_ERR "HACKERPHONE_BEACON: window done after %d beats\n", b->fired);
   if (g_hp_beacon == b)
      g_hp_beacon = NULL;
   kfree(b->buf);
   kfree(b);
}

static ssize_t hp_beacon_write(struct file *file, const char __user *ubuf,
                               size_t count, loff_t *ppos)
{
   hdd_adapter_t *a;
   struct hp_beacon *b;
   v_U8_t *raw, chan;
   eHalStatus rc;

   if (count == 1) {                /* 1-byte write = stop active beacon */
      int was = (g_hp_beacon != NULL);
      g_hp_beacon = NULL;           /* worker sees mismatch and self-frees */
      printk(KERN_ERR "HACKERPHONE_BEACON: stop requested (active=%d)\n", was);
      return count;
   }
   if (count < 25 || count > 2048)  /* 1 chan byte + >=24-byte frame */
      return -EINVAL;
   if (g_hp_ctx == NULL)
      return -ENODEV;
   if (g_hp_beacon != NULL) {       /* never overlap ROCs (that crashed the phone) */
      printk(KERN_ERR "HACKERPHONE_BEACON: busy - write 1 byte to stop first\n");
      return -EBUSY;
   }
   a = hp_find_session_adapter(g_hp_ctx);
   if (a == NULL) {
      printk(KERN_ERR "HACKERPHONE_BEACON: no active session adapter\n");
      return -ENODEV;
   }
   raw = kmalloc(count, GFP_KERNEL);
   if (raw == NULL)
      return -ENOMEM;
   if (copy_from_user(raw, ubuf, count)) {
      kfree(raw);
      return -EFAULT;
   }
   chan = raw[0];
   b = kmalloc(sizeof(*b), GFP_KERNEL);
   if (b == NULL) { kfree(raw); return -ENOMEM; }
   b->len = (v_U32_t)(count - 1);
   b->buf = kmalloc(b->len, GFP_KERNEL);
   if (b->buf == NULL) { kfree(raw); kfree(b); return -ENOMEM; }
   memcpy(b->buf, raw + 1, b->len);
   kfree(raw);
   b->sessionId = a->sessionId;
   b->hHal = WLAN_HDD_GET_HAL_CTX(a);
   b->fired = 0;
   b->max = HP_BEACON_MAX;
   INIT_DELAYED_WORK(&b->dwork, hp_beacon_worker);
   g_hp_beacon = b;                 /* mark window active */
   printk(KERN_ERR "HACKERPHONE_BEACON: ROC chan=%d %dms, beacon every %dms len=%u session=%d\n",
          (int)chan, HP_BEACON_ROC_MS, HP_BEACON_IVAL_MS,
          (unsigned int)b->len, (int)b->sessionId);
   rc = sme_RemainOnChannel(b->hHal, b->sessionId, chan, HP_BEACON_ROC_MS,
                            hp_beacon_roc_cb, a, FALSE);
   printk(KERN_ERR "HACKERPHONE_BEACON: sme_RemainOnChannel=%d\n", (int)rc);
   schedule_delayed_work(&b->dwork, msecs_to_jiffies(700));
   return count;
}

static const struct file_operations hp_beacon_fops = {
   .owner = THIS_MODULE,
   .write = hp_beacon_write,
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
    '   if (g_hp_beacon_proc == NULL) {\n'
    '      g_hp_beacon_proc = proc_create("hp_beacon", 0220, NULL, &hp_beacon_fops);\n'
    '      printk(KERN_ERR "HACKERPHONE_BEACON: /proc/hp_beacon %s\\n",\n'
    '             g_hp_beacon_proc ? "created" : "FAILED");\n'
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
    '   if (g_hp_beacon_proc != NULL) {\n'
    '      g_hp_beacon = NULL;\n'
    '      remove_proc_entry("hp_beacon", NULL);\n'
    '      g_hp_beacon_proc = NULL;\n'
    '   }'
)


def apply_once(src, old, new, label):
    n = src.count(old)
    if n != 1:
        sys.exit("FATAL: anchor %s found %d times (expected 1)" % (label, n))
    return src.replace(old, new, 1)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0010-hackerphone-proc-beacon-loop.py <wlan_hdd_main.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return
    if "HACKERPHONE 0009" not in src:
        sys.exit("FATAL: patch 0009 must be applied first (hp_shoot not found)")

    src = apply_once(src, A1_OLD, CODE10, "A1(hp_shoot_fops)")
    src = apply_once(src, INIT_OLD, INIT_NEW, "INIT(hp_beacon create)")
    src = apply_once(src, EXIT_OLD, EXIT_NEW, "EXIT(hp_beacon remove)")

    if MARKER not in src:
        sys.exit("FATAL: marker missing after apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (proc-beacon loop 0010): %s" % path)


if __name__ == "__main__":
    main()
