#!/usr/bin/env python3
"""
HACKERPHONE patch 0004 - capture the REAL return of p2pSendAction in SME.

sme_sendAction() (CORE/SME/src/sme_common/sme_Api.c) calls p2pSendAction() but
DISCARDS its return value - it only returns the global-lock status. So the "0"
our 0002 worker sees means "lock acquired + call invoked", NOT "frame posted to
the MAC/firmware pipeline". p2pSendAction() -> palSendMBMessage() is what really
hands the eWNI_SME_SEND_ACTION_FRAME_IND message to LIM/PE (-> WDA -> firmware).

This patch replaces the fire-and-forget call with one that captures the return
and prints it unfiltered, so dmesg shows whether palSendMBMessage accepted the
frame into the transmit pipeline - the deepest on-device TX confirmation.

Usage: python3 0004-hackerphone-p2psend-probe.py <sme_Api.c>
Idempotent; fails loudly if the anchor is not found exactly once.
"""
import sys

MARKER = "HACKERPHONE_P2PSEND"

ANCHOR = "        p2pSendAction(hHal, sessionId, pBuf, len, wait, noack);\n"
REPLACEMENT = (
    "        /* HACKERPHONE 0004: capture p2pSendAction (palSendMBMessage) return */\n"
    "        {\n"
    "            eHalStatus _hpP2p = p2pSendAction(hHal, sessionId, pBuf, len, wait, noack);\n"
    "            printk(KERN_ERR \"HACKERPHONE_P2PSEND: p2pSendAction returned %d "
    "(0=posted to MAC/firmware pipeline)\\n\", (int)_hpP2p);\n"
    "        }\n"
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0004-hackerphone-p2psend-probe.py <sme_Api.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    n = src.count(ANCHOR)
    if n != 1:
        sys.exit("FATAL: expected exactly 1 p2pSendAction anchor, found %d" % n)

    src = src.replace(ANCHOR, REPLACEMENT, 1)

    if MARKER not in src:
        sys.exit("FATAL: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (p2psend probe 0004): %s" % path)


if __name__ == "__main__":
    main()
