#!/usr/bin/env python3
"""
HACKERPHONE DRAFT v2 (STA+MON injection) patch.

Applied in CI to the LeonelArtuzi prima source after it is copied into the kernel
tree. Replaces the drop-stub body of hdd_mon_hard_start_xmit() in
  drivers/staging/prima/CORE/HDD/src/wlan_hdd_tx_rx.c
with code that forwards a frame injected at the monitor netdev to an associated
STA session via sme_sendAction() - the exact primitive the driver already uses to
TX action frames on a station session (see __wlan_hdd_mgmt_tx in wlan_hdd_p2p.c).

Why v2 (vs 0001): standalone monitor (con_mode=4) creates NO session, so 0001's
SoftAP route was a dead end. In STA+MON there IS an associated STA session; this
routes injected frames through it. Guard is simply "a STA adapter exists" - in
pure monitor hdd_get_adapter(...,WLAN_HDD_INFRA_STATION) returns NULL -> stock drop.

Goal of THIS patch + CI run: prove it COMPILES and LINKS (0 unresolved symbols).
It does NOT prove on-air TX. Firmware likely accepts only own-session frames, not
arbitrary spoofed injection - the gated on-air test on our own AP decides.

Usage: python3 0002-hackerphone-sta-mon-inject.py <path-to-wlan_hdd_tx_rx.c>
Idempotent; fails loudly if it cannot find exactly one stub to replace.
"""
import re
import sys

MARKER = "HACKERPHONE DRAFT"

NEW_FUNC = r"""/* HACKERPHONE DRAFT v3 (STA+MON injection, deferred to process context) ------
 * The monitor netdev xmit runs in atomic/softirq context (qdisc lock held). A
 * direct sme_sendAction() there fails: vos_lock_acquire() returns E_FAULT when
 * in_interrupt() is true -> sme_AcquireGlobalLock -> eHAL_STATUS_INVALID_PARAMETER
 * (12). So copy the injected 802.11 frame and defer the sme_sendAction() call to a
 * workqueue, which runs in process context where the SME global mutex can be held.
 * Guard: only when a STA adapter exists (absent in pure con_mode=4 monitor). */
struct hp_mon_tx {
   struct work_struct work;
   tHalHandle hHal;
   v_U8_t *buf;
   v_U32_t len;
   v_U8_t sessionId;
};

static void hp_mon_tx_worker(struct work_struct *w)
{
   struct hp_mon_tx *t = container_of(w, struct hp_mon_tx, work);
   eHalStatus st;
   printk(KERN_ERR "HACKERPHONE_WQ: sme_sendAction session=%d len=%u (process ctx)\n",
          (int)t->sessionId, (unsigned int)t->len);
   /* noack=0 -> LIM uses halTxFrameWithTxComplete + limP2PActionCnf, so the
    * firmware TX-complete verdict (txCompleteStatus) is reported (patch 0005). */
   st = sme_sendAction(t->hHal, t->sessionId, t->buf, t->len, 0, 0 /*ack-tracked*/);
   printk(KERN_ERR "HACKERPHONE_WQ: sme_sendAction returned %d\n", (int)st);
   kfree(t->buf);
   kfree(t);
}

int hdd_mon_hard_start_xmit(struct sk_buff *skb, struct net_device *dev)
{
   hdd_adapter_t *pMonAdapter = WLAN_HDD_GET_PRIV_PTR(dev);
   hdd_adapter_t *pStaAdapter = NULL;
   hdd_context_t *pHddCtx = NULL;
   struct hp_mon_tx *t;
   v_U8_t *buf;
   v_U32_t len;

   printk(KERN_ERR "HACKERPHONE_XMIT: ENTERED skb_len=%u\n",
          (unsigned int)(skb ? skb->len : 0));

   if (pMonAdapter == NULL)
      goto drop;
   pHddCtx = pMonAdapter->pHddCtx;
   if (pHddCtx == NULL)
      goto drop;

   /* A STA interface exists only in STA+MON (not in standalone monitor). */
   pStaAdapter = hdd_get_adapter(pHddCtx, WLAN_HDD_INFRA_STATION);
   if (pStaAdapter == NULL) {
      printk(KERN_ERR "HACKERPHONE_XMIT: reached but NO STA adapter\n");
      goto drop;
   }

   /* skb from the monitor netdev is a raw 802.11 frame, usually prefixed with a
    * radiotap header; strip it (it_version==0; it_len = bytes 2..3, LE). */
   buf = skb->data;
   len = skb->len;
   if (len >= 4 && buf[0] == 0x00) {
      v_U32_t rtap_len = (v_U32_t)buf[2] | ((v_U32_t)buf[3] << 8);
      if (rtap_len < len) {
         buf += rtap_len;
         len -= rtap_len;
      }
   }
   if (len < 24)   /* shorter than an 802.11 MAC header: nothing sensible to TX */
      goto drop;

   /* Defer to process context (see header comment). GFP_ATOMIC: we are atomic. */
   t = kmalloc(sizeof(*t), GFP_ATOMIC);
   if (t == NULL)
      goto drop;
   t->buf = kmalloc(len, GFP_ATOMIC);
   if (t->buf == NULL) {
      kfree(t);
      goto drop;
   }
   memcpy(t->buf, buf, len);
   t->len = len;
   t->sessionId = pStaAdapter->sessionId;
   t->hHal = WLAN_HDD_GET_HAL_CTX(pStaAdapter);
   INIT_WORK(&t->work, hp_mon_tx_worker);
   printk(KERN_ERR "HACKERPHONE_XMIT: deferring inject to workqueue session=%d len=%u\n",
          (int)t->sessionId, (unsigned int)len);
   schedule_work(&t->work);

   kfree_skb(skb);
   return NETDEV_TX_OK;

drop:
   printk(KERN_ERR "HACKERPHONE_XMIT: DROP path taken\n");
   kfree_skb(skb);
   return NETDEV_TX_OK;
}"""

STUB_RE = re.compile(
    r"int\s+hdd_mon_hard_start_xmit\s*\(\s*struct\s+sk_buff\s*\*\s*skb\s*,"
    r"\s*struct\s+net_device\s*\*\s*dev\s*\)\s*\{"
    r".*?Dropping the packet.*?return\s+NETDEV_TX_OK;\s*\}",
    re.DOTALL,
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0002-hackerphone-sta-mon-inject.py <wlan_hdd_tx_rx.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    matches = STUB_RE.findall(src)
    if len(matches) != 1:
        sys.exit("FATAL: expected exactly 1 hdd_mon_hard_start_xmit stub, found %d" % len(matches))

    new_src = STUB_RE.sub(lambda m: NEW_FUNC, src, count=1)
    if MARKER not in new_src or new_src == src:
        sys.exit("FATAL: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(new_src)
    print("PATCHED (STA+MON inject v2): %s" % path)


if __name__ == "__main__":
    main()
