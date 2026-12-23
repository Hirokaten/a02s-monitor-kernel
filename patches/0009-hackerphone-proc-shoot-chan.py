#!/usr/bin/env python3
"""
HACKERPHONE patch 0009 - /proc/hp_shoot: channel-park (ROC) + inject in ONE write.

The proven session-less on-air recipe is "iw dev wlan0 roc start <freq> <ms>" then
write a frame to /proc/hp_inject during the window (patch 0007). This patch folds
both into a single self-contained in-kernel operation so no external `iw roc` tool
is needed and there is no dependence on the ROC link-state timing window from user
space.

/proc/hp_shoot write format: first byte = channel number (1..14), remaining bytes =
raw 802.11 management frame (>=24 bytes, NO radiotap). The handler:
  1. finds the active SME session adapter (reuses patch 0007 helper),
  2. calls sme_RemainOnChannel(hHal, sessionId, chan, 2000ms, cb, adapter, FALSE)
     to park the radio on the channel (network-less transient ROC session; the same
     SME API that `iw roc` drives - see wlan_hdd_p2p.c wlan_hdd_request_remain_on_channel),
  3. schedules a delayed work that sme_sendAction()s the frame ~700ms later (after
     the channel settles) and repeats a few times inside the ROC window.

Depends on patch 0007 (reuses g_hp_ctx, hp_find_session_adapter, the proc init/exit
hooks). Applied to the SAME file (wlan_hdd_main.c) AFTER 0007.

Usage: python3 0009-hackerphone-proc-shoot-chan.py <wlan_hdd_main.c>
Idempotent; fails loudly if any anchor is not found exactly once.
"""
import sys

MARKER = "HACKERPHONE 0009"

# Inserted right before 0007's hp_inject_fops definition. Raw string: real newlines
# stay newlines, and typed \n stays backslash-n (correct for C printk), exactly like
# patch 0007's own code block.
CODE9 = r"""/* HACKERPHONE 0009: /proc/hp_shoot = park a channel (ROC) then inject, one write.
 * Format: byte0 = channel (1..14), rest = raw 802.11 mgmt frame (no radiotap).
 * Self-contained: folds the proven "iw roc + /proc/hp_inject" recipe into the
 * kernel so session-less on-air injection needs no external iw roc. */
static struct proc_dir_entry *g_hp_shoot_proc = NULL;

struct hp_shoot {
   struct delayed_work dwork;
   tHalHandle hHal;
   v_U8_t *buf;
   v_U32_t len;
   v_U8_t sessionId;
   int fired;
};

static eHalStatus hp_roc_cb(tHalHandle hHal, void *pCtx, eHalStatus status)
{
   printk(KERN_ERR "HACKERPHONE_SHOOT: ROC ready cb status=%d\n", (int)status);
   return eHAL_STATUS_SUCCESS;
}

static void hp_shoot_worker(struct work_struct *w)
{
   struct hp_shoot *s = container_of(to_delayed_work(w), struct hp_shoot, dwork);
   eHalStatus st;
   st = sme_sendAction(s->hHal, s->sessionId, s->buf, s->len, 0, 0);
   printk(KERN_ERR "HACKERPHONE_SHOOT: inject #%d sme_sendAction=%d len=%u\n",
          s->fired, (int)st, (unsigned int)s->len);
   s->fired++;
   if (s->fired < 4) {
      schedule_delayed_work(&s->dwork, msecs_to_jiffies(250));
      return;
   }
   kfree(s->buf);
   kfree(s);
}

static ssize_t hp_shoot_write(struct file *file, const char __user *ubuf,
                              size_t count, loff_t *ppos)
{
   hdd_adapter_t *a;
   struct hp_shoot *s;
   v_U8_t *raw, chan;
   eHalStatus rc;

   if (count < 25 || count > 2048)   /* 1 chan byte + >=24-byte frame */
      return -EINVAL;
   if (g_hp_ctx == NULL)
      return -ENODEV;
   a = hp_find_session_adapter(g_hp_ctx);
   if (a == NULL) {
      printk(KERN_ERR "HACKERPHONE_SHOOT: no active session adapter\n");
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
   s = kmalloc(sizeof(*s), GFP_KERNEL);
   if (s == NULL) { kfree(raw); return -ENOMEM; }
   s->len = (v_U32_t)(count - 1);
   s->buf = kmalloc(s->len, GFP_KERNEL);
   if (s->buf == NULL) { kfree(raw); kfree(s); return -ENOMEM; }
   memcpy(s->buf, raw + 1, s->len);
   kfree(raw);
   s->sessionId = a->sessionId;
   s->hHal = WLAN_HDD_GET_HAL_CTX(a);
   s->fired = 0;
   INIT_DELAYED_WORK(&s->dwork, hp_shoot_worker);
   printk(KERN_ERR "HACKERPHONE_SHOOT: ROC chan=%d then inject len=%u session=%d\n",
          (int)chan, (unsigned int)s->len, (int)s->sessionId);
   rc = sme_RemainOnChannel(s->hHal, s->sessionId, chan, 2000,
                            hp_roc_cb, a, FALSE);
   printk(KERN_ERR "HACKERPHONE_SHOOT: sme_RemainOnChannel=%d\n", (int)rc);
   schedule_delayed_work(&s->dwork, msecs_to_jiffies(700));
   return count;
}

static const struct file_operations hp_shoot_fops = {
   .owner = THIS_MODULE,
   .write = hp_shoot_write,
};

static const struct file_operations hp_inject_fops = {"""

A1_OLD = "static const struct file_operations hp_inject_fops = {"

INIT_OLD = (
    '      g_hp_proc = proc_create("hp_inject", 0220, NULL, &hp_inject_fops);\n'
    '      printk(KERN_ERR "HACKERPHONE_INJ: /proc/hp_inject %s\\n",\n'
    '             g_hp_proc ? "created" : "FAILED");\n'
    '   }'
)
INIT_NEW = (
    INIT_OLD +
    '\n'
    '   if (g_hp_shoot_proc == NULL) {\n'
    '      g_hp_shoot_proc = proc_create("hp_shoot", 0220, NULL, &hp_shoot_fops);\n'
    '      printk(KERN_ERR "HACKERPHONE_SHOOT: /proc/hp_shoot %s\\n",\n'
    '             g_hp_shoot_proc ? "created" : "FAILED");\n'
    '   }'
)

EXIT_OLD = (
    '   if (g_hp_proc != NULL) {\n'
    '      remove_proc_entry("hp_inject", NULL);\n'
    '      g_hp_proc = NULL;\n'
    '   }'
)
EXIT_NEW = (
    EXIT_OLD +
    '\n'
    '   if (g_hp_shoot_proc != NULL) {\n'
    '      remove_proc_entry("hp_shoot", NULL);\n'
    '      g_hp_shoot_proc = NULL;\n'
    '   }'
)


def apply_once(src, old, new, label):
    n = src.count(old)
    if n != 1:
        sys.exit("FATAL: anchor %s found %d times (expected 1)" % (label, n))
    return src.replace(old, new, 1)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0009-hackerphone-proc-shoot-chan.py <wlan_hdd_main.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return
    if "HACKERPHONE 0007" not in src:
        sys.exit("FATAL: patch 0007 must be applied first (hp_inject not found)")

    src = apply_once(src, A1_OLD, CODE9, "A1(hp_inject_fops)")
    src = apply_once(src, INIT_OLD, INIT_NEW, "INIT(hp_shoot create)")
    src = apply_once(src, EXIT_OLD, EXIT_NEW, "EXIT(hp_shoot remove)")

    if MARKER not in src:
        sys.exit("FATAL: marker missing after apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (proc-shoot chan 0009): %s" % path)


if __name__ == "__main__":
    main()
