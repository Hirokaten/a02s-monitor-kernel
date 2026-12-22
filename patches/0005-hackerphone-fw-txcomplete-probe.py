#!/usr/bin/env python3
"""
HACKERPHONE patch 0005 - log the FIRMWARE TX-complete verdict for our frame.

Deepest on-device confirmation that an injected frame actually went on air.
In CORE/MAC/src/pe/lim/limP2P.c:
  - limSendP2PActionFrame() builds the mgmt/action frame and hands it to the
    firmware. For noack=0 (patch 0002 now sends noack=0) it uses
    halTxFrameWithTxComplete(..., limP2PActionCnf, ...), registering a TX-complete
    callback.
  - limP2PActionCnf() is invoked by the firmware TX path with txCompleteStatus:
    nonzero => the frame was actually transmitted (and, being unicast to our AP,
    ACKed); zero => TX failed. This is the firmware's own verdict.

This patch adds unfilterable printk probes:
  (1) at limSendP2PActionFrame entry  -> HACKERPHONE_LIMSEND (reached + subType)
  (2) after halTxFrameWithTxComplete   -> HACKERPHONE_HALTX  (HAL accepted for TX)
  (3) in limP2PActionCnf               -> HACKERPHONE_TXCNF  (firmware verdict)

Usage: python3 0005-hackerphone-fw-txcomplete-probe.py <limP2P.c>
Idempotent; fails loudly if any anchor is not found exactly once.
"""
import sys

MARKER = "HACKERPHONE_TXCNF"

# (1) entry probe - confirm our frame reaches the LIM action-frame sender
ANCHOR1 = (
    '    limLog( pMac, LOG1, FL("sending pFc->type=%d pFc->subType=%d"),\n'
    "                            pFc->type, pFc->subType);\n"
)
ADD1 = ANCHOR1 + (
    '    printk(KERN_ERR "HACKERPHONE_LIMSEND: limSendP2PActionFrame type=%d subType=%d\\n",\n'
    "           (int)pFc->type, (int)pFc->subType);\n"
)

# (2) HAL-accept probe - did HAL take the frame for firmware TX (noack=0 branch)
ANCHOR2 = (
    "        halstatus = halTxFrameWithTxComplete( pMac, pPacket, (tANI_U16)nBytes,\n"
    "                        HAL_TXRX_FRM_802_11_MGMT, ANI_TXDIR_TODS,\n"
    "                        7,/*SMAC_SWBD_TX_TID_MGMT_HIGH */ limTxComplete, pFrame,\n"
    "                        limP2PActionCnf, txFlag, pMac->lim.txBdToken++ );\n"
)
ADD2 = ANCHOR2 + (
    '        printk(KERN_ERR "HACKERPHONE_HALTX: halTxFrameWithTxComplete halstatus=%d '
    '(0=handed to firmware TX)\\n", (int)halstatus);\n'
)

# (3) firmware TX-complete verdict probe (anchor incl. the unique comment that
#     follows this specific `if` inside limP2PActionCnf, to disambiguate)
ANCHOR3 = (
    "    if (pMac->lim.mgmtFrameSessionId != 0xff)\n"
    "    {\n"
    "        /* The session entry might be invalid(0xff) action confirmation received after\n"
)
ADD3 = (
    '    printk(KERN_ERR "HACKERPHONE_TXCNF: firmware txCompleteStatus=%u '
    '(nonzero=frame transmitted/ACKed on air)\\n", (unsigned int)txCompleteSuccess);\n'
    + ANCHOR3
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0005-hackerphone-fw-txcomplete-probe.py <limP2P.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    for name, anchor, add in (
        ("entry", ANCHOR1, ADD1),
        ("haltx", ANCHOR2, ADD2),
        ("txcnf", ANCHOR3, ADD3),
    ):
        n = src.count(anchor)
        if n != 1:
            sys.exit("FATAL: anchor '%s' found %d times (expected 1)" % (name, n))
        src = src.replace(anchor, add, 1)

    if MARKER not in src:
        sys.exit("FATAL: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (fw tx-complete probe 0005): %s" % path)


if __name__ == "__main__":
    main()
