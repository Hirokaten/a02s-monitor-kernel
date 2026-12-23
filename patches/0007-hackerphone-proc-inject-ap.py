#!/usr/bin/env python3
"""
HACKERPHONE patch 0007 - /proc inject entry point (works in SoftAP / AP mode).

The driver's valid interface combinations forbid AP + monitor at the same time
(`iw phy` shows: {managed,IBSS/AP,P2P} OR {managed,monitor} - never AP+monitor).
So the mon0 xmit inject path (patch 0002) is unavailable while the phone runs its
own SoftAP. This patch adds a mode-independent injection trigger:

    /proc/hp_inject  - write a raw 802.11 frame (no radiotap) and it is TX'd via
                       sme_sendAction() on the FIRST active SME session found
                       (SoftAP, P2P-GO or STA).

Combined with patch 0006 (arbitrary dest/src keyed on any active BSS), this gives
standalone injection with NO external network joined: bring up an own open SoftAP
(creates a self BSS/session), then write frames to /proc/hp_inject. Lab / own-
hardware research use.

Patches CORE/HDD/src/wlan_hdd_main.c:
  1. inserts the proc-inject code (globals, workqueue worker, write handler,
     file_operations, init/exit helpers) just before __hdd_open();
  2. calls hp_inject_init(pHddCtx) inside __hdd_open() so the proc entry is created
     (once) when any interface comes up and the HDD ctx is stashed;
  3. calls hp_inject_exit() at the top of hdd_wlan_exit() so the proc entry is
     removed on module unload (else a dangling fops -> crash on next access).

Usage: python3 0007-hackerphone-proc-inject-ap.py <path-to-wlan_hdd_main.c>
Idempotent; fails loudly if any anchor is not found exactly once.
"""
import sys

MARKER = "HACKERPHONE 0007"

CODE_BLOCK = r"""/* HACKERPHONE 0007: /proc inject entry for AP-mode (SoftAP) injection ---------
 * mon0 cannot coexist with an AP (valid interface combinations forbid AP+monitor),
 * so the mon0 xmit path (patch 0002) is unavailable while running our own SoftAP.
 * /proc/hp_inject: write a raw 802.11 frame (no radiotap) -> TX via sme_sendAction()
 * on the first active SME session (SoftAP/P2P-GO/STA). With patch 0006 this gives
 * standalone injection with no network joined. Lab / own-hardware use. */
#include <linux/proc_fs.h>
#include <linux/uaccess.h>

static hdd_context_t *g_hp_ctx = NULL;
static struct proc_dir_entry *g_hp_proc = NULL;

struct hp_inj_tx {
   struct work_struct work;
   tHalHandle hHal;
   v_U8_t *buf;
   v_U32_t len;
   v_U8_t sessionId;
};

static void hp_inj_tx_worker(struct work_struct *w)
{
   struct hp_inj_tx *t = container_of(w, struct hp_inj_tx, work);
   eHalStatus st;
   printk(KERN_ERR "HACKERPHONE_INJ: sme_sendAction session=%d len=%u (proc ctx)\n",
          (int)t->sessionId, (unsigned int)t->len);
   st = sme_sendAction(t->hHal, t->sessionId, t->buf, t->len, 0, 0);
   printk(KERN_ERR "HACKERPHONE_INJ: sme_sendAction returned %d\n", (int)st);
   kfree(t->buf);
   kfree(t);
}

/* first adapter that owns a session (SoftAP / P2P-GO / STA). Logs every adapter
 * so we can see device_mode / sessionId / event_flags when selection is unclear. */
static hdd_adapter_t *hp_find_session_adapter(hdd_context_t *ctx)
{
   hdd_adapter_list_node_t *node = NULL, *next = NULL;
   VOS_STATUS status;
   hdd_adapter_t *a, *cand = NULL;
   if (ctx == NULL)
      return NULL;
   status = hdd_get_front_adapter(ctx, &node);
   while (node != NULL && status == VOS_STATUS_SUCCESS) {
      a = node->pAdapter;
      if (a != NULL) {
         printk(KERN_ERR "HACKERPHONE_INJ: adapter mode=%d sessionId=%d flags=0x%lx\n",
                (int)a->device_mode, (int)a->sessionId,
                (unsigned long)a->event_flags);
         if (cand == NULL && a->sessionId != 0xFF &&
             (a->device_mode == WLAN_HDD_SOFTAP ||
              a->device_mode == WLAN_HDD_P2P_GO ||
              a->device_mode == WLAN_HDD_INFRA_STATION))
            cand = a;
      }
      status = hdd_get_next_adapter(ctx, node, &next);
      node = next;
   }
   return cand;
}

static ssize_t hp_inject_write(struct file *file, const char __user *ubuf,
                               size_t count, loff_t *ppos)
{
   hdd_adapter_t *a;
   struct hp_inj_tx *t;
   v_U8_t *buf;

   if (count < 24 || count > 2048)
      return -EINVAL;
   if (g_hp_ctx == NULL)
      return -ENODEV;
   a = hp_find_session_adapter(g_hp_ctx);
   if (a == NULL) {
      printk(KERN_ERR "HACKERPHONE_INJ: no active session adapter\n");
      return -ENODEV;
   }
   buf = kmalloc(count, GFP_KERNEL);
   if (buf == NULL)
      return -ENOMEM;
   if (copy_from_user(buf, ubuf, count)) {
      kfree(buf);
      return -EFAULT;
   }
   t = kmalloc(sizeof(*t), GFP_KERNEL);
   if (t == NULL) {
      kfree(buf);
      return -ENOMEM;
   }
   t->buf = buf;
   t->len = (v_U32_t)count;
   t->sessionId = a->sessionId;
   t->hHal = WLAN_HDD_GET_HAL_CTX(a);
   INIT_WORK(&t->work, hp_inj_tx_worker);
   printk(KERN_ERR "HACKERPHONE_INJ: queued len=%u mode=%d session=%d\n",
          (unsigned int)count, (int)a->device_mode, (int)a->sessionId);
   schedule_work(&t->work);
   return count;
}

static const struct file_operations hp_inject_fops = {
   .owner = THIS_MODULE,
   .write = hp_inject_write,
};

static void hp_inject_init(hdd_context_t *ctx)
{
   g_hp_ctx = ctx;
   if (g_hp_proc == NULL) {
      g_hp_proc = proc_create("hp_inject", 0220, NULL, &hp_inject_fops);
      printk(KERN_ERR "HACKERPHONE_INJ: /proc/hp_inject %s\n",
             g_hp_proc ? "created" : "FAILED");
   }
}

static void hp_inject_exit(void)
{
   if (g_hp_proc != NULL) {
      remove_proc_entry("hp_inject", NULL);
      g_hp_proc = NULL;
   }
   g_hp_ctx = NULL;
}

int __hdd_open(struct net_device *dev)"""

# anchor 1: the __hdd_open definition line (unique)
A1_OLD = "int __hdd_open(struct net_device *dev)"
A1_NEW = CODE_BLOCK

# anchor 2: create the proc entry / stash ctx inside __hdd_open (unique string)
A2_OLD = (
    "   if (test_bit(DEVICE_IFACE_OPENED, &pAdapter->event_flags)) {\n"
    "          hddLog(VOS_TRACE_LEVEL_DEBUG, \"%s: session already opened for the adapter\",\n"
)
A2_NEW = (
    "   hp_inject_init(pHddCtx);\n"
    "   if (test_bit(DEVICE_IFACE_OPENED, &pAdapter->event_flags)) {\n"
    "          hddLog(VOS_TRACE_LEVEL_DEBUG, \"%s: session already opened for the adapter\",\n"
)

# anchor 3: remove the proc entry at the top of hdd_wlan_exit (unique block)
A3_OLD = (
    "   if (VOS_MONITOR_MODE == hdd_get_conparam())\n"
    "   {\n"
    "      hddLog(VOS_TRACE_LEVEL_ERROR,\"%s: MONITOR MODE\",__func__);\n"
    "      wlan_hdd_mon_close(pHddCtx);\n"
    "      goto free_hdd_ctx;\n"
    "   }"
)
A3_NEW = (
    "   hp_inject_exit();\n\n"
    "   if (VOS_MONITOR_MODE == hdd_get_conparam())\n"
    "   {\n"
    "      hddLog(VOS_TRACE_LEVEL_ERROR,\"%s: MONITOR MODE\",__func__);\n"
    "      wlan_hdd_mon_close(pHddCtx);\n"
    "      goto free_hdd_ctx;\n"
    "   }"
)


def apply_once(src, old, new, label):
    n = src.count(old)
    if n != 1:
        sys.exit("FATAL: anchor %s found %d times (expected 1)" % (label, n))
    return src.replace(old, new, 1)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0007-hackerphone-proc-inject-ap.py <wlan_hdd_main.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    src = apply_once(src, A1_OLD, A1_NEW, "A1(__hdd_open def)")
    src = apply_once(src, A2_OLD, A2_NEW, "A2(init call)")
    src = apply_once(src, A3_OLD, A3_NEW, "A3(exit call)")

    if MARKER not in src:
        sys.exit("FATAL: marker missing after apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (proc-inject AP 0007): %s" % path)


if __name__ == "__main__":
    main()
