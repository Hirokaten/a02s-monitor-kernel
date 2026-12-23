#!/usr/bin/env python3
"""
HACKERPHONE patch 0008 - session-less injection via the self-STA.

GOAL: let an injected management/action frame transmit when there is NO active
PE session (e.g. the STA interface is UP but NOT associated to any network, or
pure monitor alongside an up-but-unconnected STA). This is the "inject without
joining any network" path.

WHY it works (proven by source read, LeonelArtuzi a02q @60cf5057):
 - Bringing a STA interface UP (ifconfig up -> sme_OpenSession ->
   csrRoamOpenSession -> csrIssueAddStaForSessionReq -> eWNI_SME_ADD_STA_SELF_REQ
   -> WDA_ProcessAddStaSelfReq -> WDI_AddSTASelfReq) registers a *self-STA* in the
   firmware BEFORE any association. So a self-STA (keyed by our own MAC) exists
   even with no network joined.
 - The TX primitive WDA_TxPacket / halTxFrameWithTxComplete has NO PE-session
   check. WDI_FillTxBd, for a frame with WDI_USE_SELF_STA_REQUESTED_MASK (==0x2),
   on this build (HAL_SELF_STA_PER_BSS defined) looks the frame up by ADDR2 (our
   self MAC) in the STA table and uses that self-STA index - no session needed.
 - The ONLY thing that drops our injected frame today is limSendP2PActionFrame():
   when it finds no active PE session it calls limSendSmeRsp(..._FAILURE) + return.

WHAT this patch changes in CORE/MAC/src/pe/lim/limP2P.c (limSendP2PActionFrame):
 1. When no active session is found, DO NOT drop. Leave psessionEntry = NULL and
    fall through to the existing packet-build + halTxFrameWithTxComplete path
    (so patch 0005's HALTX/TXCNF probes still report the firmware verdict).
 2. When psessionEntry == NULL, set txFlag |= HAL_USE_SELF_STA_REQUESTED_MASK so
    WDI keys the frame to our self-STA (requires the injected frame's ADDR2 = our
    own self MAC; the test harness sets that).
 3. Guard the one WLAN_FEATURE_11W psessionEntry->limRmfEnabled dereference so a
    NULL session cannot crash the kernel on an action frame.

HAL_USE_SELF_STA_REQUESTED_MASK is already used a few lines below (the function
sets HAL_USE_BD_RATE2_FOR_MANAGEMENT_FRAME / HAL_USE_FW_IN_TX_PATH), so the symbol
is in scope and - by the driver's own pass-through design - equals WDI's 0x2.

Firmware caveat: a management self-STA frame with no peer is exactly what a SCAN
probe-request is, and those radiate - so firmware is known to send session-less
self-STA mgmt frames. Whether it treats an ACTION subtype identically is decided
only by the on-air test. This patch only opens the host path.

Usage: python3 0008-hackerphone-selfsta-nosession-tx.py <limP2P.c>
Idempotent; fails loudly if any anchor is not found exactly once.
"""
import re
import sys

MARKER = "HACKERPHONE 0008"

# (1) Replace the "no active session -> drop" block with "fall through, no drop".
DROP_RE = re.compile(
    r"if\(\s*!isSessionActive\s*\)\s*\{\s*"
    r"limSendSmeRsp\(\s*pMac,\s*eWNI_SME_ACTION_FRAME_SEND_CNF,\s*"
    r"eHAL_STATUS_FAILURE,\s*pMbMsg->sessionId,\s*0\s*\);\s*"
    r"return;\s*\}",
    re.DOTALL,
)
DROP_NEW = (
    "if( !isSessionActive )\n"
    "        {\n"
    "            /* HACKERPHONE 0008: no PE session (STA up but not associated).\n"
    "             * Do NOT drop. Proceed with psessionEntry = NULL; below we set\n"
    "             * HAL_USE_SELF_STA_REQUESTED_MASK so WDI keys the frame to our\n"
    "             * self-STA (registered at ifconfig-up), bypassing the session. */\n"
    "            printk(KERN_ERR \"HACKERPHONE_0008: no PE session -> self-STA TX path\\n\");\n"
    "            psessionEntry = NULL;\n"
    "        }"
)

# (2) Set the self-STA flag when there is no session. Anchor: the unique BD-rate2
#     line that runs for every frame, just before the subtype-specific txFlag bits.
FLAG_ANCHOR = "    txFlag |= HAL_USE_BD_RATE2_FOR_MANAGEMENT_FRAME;"
FLAG_NEW = FLAG_ANCHOR + (
    "\n\n"
    "    /* HACKERPHONE 0008: session-less -> key the frame to our own self-STA. */\n"
    "    if (psessionEntry == NULL)\n"
    "    {\n"
    "        txFlag |= HAL_USE_SELF_STA_REQUESTED_MASK;\n"
    "        printk(KERN_ERR \"HACKERPHONE_0008: session-less, set SELF_STA txFlag=0x%x\\n\",\n"
    "               (unsigned int)txFlag);\n"
    "    }"
)

# (3) Guard the 11W NULL-session deref so an action frame cannot crash the kernel.
RMF_ANCHOR = "psessionEntry->limRmfEnabled && (!limIsGroupAddr(pMacHdr->da)) &&"
RMF_NEW = "(psessionEntry && psessionEntry->limRmfEnabled) && (!limIsGroupAddr(pMacHdr->da)) &&"


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0008-hackerphone-selfsta-nosession-tx.py <limP2P.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    # (1) drop -> fall through
    n = len(DROP_RE.findall(src))
    if n != 1:
        sys.exit("FATAL: isSessionActive drop block found %d times (expected 1)" % n)
    # lambda replacement: re.sub must NOT re-interpret \n etc. in DROP_NEW.
    src = DROP_RE.sub(lambda m: DROP_NEW, src, count=1)

    # (2) self-STA flag
    if src.count(FLAG_ANCHOR) != 1:
        sys.exit("FATAL: BD_RATE2 anchor found %d times (expected 1)"
                 % src.count(FLAG_ANCHOR))
    src = src.replace(FLAG_ANCHOR, FLAG_NEW, 1)

    # (3) 11W NULL guard
    if src.count(RMF_ANCHOR) != 1:
        sys.exit("FATAL: limRmfEnabled anchor found %d times (expected 1)"
                 % src.count(RMF_ANCHOR))
    src = src.replace(RMF_ANCHOR, RMF_NEW, 1)

    if MARKER not in src:
        sys.exit("FATAL: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (self-STA no-session TX 0008): %s" % path)


if __name__ == "__main__":
    main()
