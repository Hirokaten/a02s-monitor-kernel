#!/usr/bin/env python3
"""
HACKERPHONE DRAFT patch (step 11) - activate prima monitor-mode TX (injection).

Applied in CI to the LeonelArtuzi prima source AFTER it is copied into the kernel
tree. Replaces the drop-stub body of hdd_mon_hard_start_xmit() in
  drivers/staging/prima/CORE/HDD/src/wlan_hdd_tx_rx.c
with code that feeds the frame into the driver's existing-but-dormant monitor
mgmt-TX path (enqueue on the monitor adapter's wmm_tx_queue, then wake the
hdd_mon_tx_work_queue worker on a companion SoftAP session -> WLANSAP_SendAction).

Goal of THIS patch + CI run: prove the activation COMPILES and the module still
LINKS (0 unresolved symbols) against the kernel. It does NOT prove on-air TX;
runtime behaviour (firmware session gate, INIT_WORK-per-xmit, needs a companion
SoftAP session) is gated to a later, separately-approved on-air test.

Usage: python3 0001-hackerphone-monitor-tx-draft.py <path-to-wlan_hdd_tx_rx.c>
Idempotent, and fails loudly if it cannot find exactly one stub to replace.
"""
import re
import sys

MARKER = "HACKERPHONE DRAFT (monitor-mode TX"

NEW_FUNC = r"""int hdd_mon_hard_start_xmit(struct sk_buff *skb, struct net_device *dev)
{
   /* HACKERPHONE DRAFT (monitor-mode TX / injection activation) ---------------
    * Stock prima drops every frame handed to the monitor netdev here, which is
    * why aireplay injection measures 0 percent. This draft instead feeds the
    * frame into the driver's existing (but dormant) monitor mgmt-TX path:
    *   enqueue skb on the monitor adapter's wmm_tx_queue, then wake the
    *   hdd_mon_tx_work_queue worker on a companion SoftAP session, which
    *   forwards the frame via WLANSAP_SendAction (the real WDI/HAL TX path).
    * Guarded: with no companion SoftAP session (or on any error) it falls back
    * to the stock drop, so behaviour is unchanged until such a session exists.
    * NOT YET VALIDATED ON AIR - firmware may still gate TX to a valid session,
    * and monTxWorkQueue INIT_WORK-per-xmit must be hardened before any flash. */
   hdd_adapter_t *pMonAdapter = WLAN_HDD_GET_PRIV_PTR(dev);
   hdd_adapter_t *pSapAdapter = NULL;
   skb_list_node_t *pktNode = NULL;
   v_SIZE_t pktListSize = 0;
   VOS_STATUS status = VOS_STATUS_E_FAILURE;

   if (pMonAdapter == NULL || pMonAdapter->pHddCtx == NULL)
      goto drop;

   pSapAdapter = hdd_get_adapter(pMonAdapter->pHddCtx, WLAN_HDD_SOFTAP);
   if (pSapAdapter == NULL)
      goto drop;

   pktNode = (skb_list_node_t *)&skb->cb;
   pktNode->skb = skb;
   pktNode->userPriority = 0;
   INIT_LIST_HEAD(&pktNode->anchor);

   spin_lock_bh(&pMonAdapter->wmm_tx_queue[0].lock);
   status = hdd_list_insert_back_size(&pMonAdapter->wmm_tx_queue[0],
                                      &pktNode->anchor, &pktListSize);
   spin_unlock_bh(&pMonAdapter->wmm_tx_queue[0].lock);
   if (!VOS_IS_STATUS_SUCCESS(status))
      goto drop;

   /* monTxWorkQueue is declared but never INIT_WORK'd by stock prima; init it
    * once (adapter is zero-allocated so .func is NULL until first use). */
   if (pSapAdapter->monTxWorkQueue.func == NULL)
      INIT_WORK(&pSapAdapter->monTxWorkQueue, hdd_mon_tx_work_queue);
   schedule_work(&pSapAdapter->monTxWorkQueue);
   return NETDEV_TX_OK;

drop:
   VOS_TRACE( VOS_MODULE_ID_HDD_DATA, VOS_TRACE_LEVEL_ERROR,
           "%s: Packet Rcvd at Monitor interface,"
             " Dropping the packet",__func__);
   kfree_skb(skb);
   return NETDEV_TX_OK;
}"""

# Match the stock stub function, whitespace-tolerant, from signature to the
# closing brace right after the stock "return NETDEV_TX_OK;".
STUB_RE = re.compile(
    r"int\s+hdd_mon_hard_start_xmit\s*\(\s*struct\s+sk_buff\s*\*\s*skb\s*,"
    r"\s*struct\s+net_device\s*\*\s*dev\s*\)\s*\{"
    r".*?Dropping the packet.*?return\s+NETDEV_TX_OK;\s*\}",
    re.DOTALL,
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0001-hackerphone-monitor-tx-draft.py <wlan_hdd_tx_rx.c>")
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
    print("PATCHED (monitor-TX draft activated): %s" % path)


if __name__ == "__main__":
    main()
