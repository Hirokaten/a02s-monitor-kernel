#!/usr/bin/env python3
"""
HACKERPHONE patch 0012 - arbitrary SOURCE MAC (addr2) for injected MGMT frames.

Context: patch 0006 already lets us inject mgmt frames to an arbitrary DEST by
falling back to an active BSS's bcast STA index -- but ONLY in the unicast-dest
branch of WDI_FillTxBd. Frames injected via the self-STA path (sme_sendAction
mgmt TX, ucTxFlag & WDI_USE_SELF_STA_REQUESTED_MASK) take a DIFFERENT branch
(the `#ifdef HAL_SELF_STA_PER_BSS` block), which derives the TX descriptor STA
index from ADDR2 (the frame's SOURCE MAC, expected to be our own self MAC).
When we inject a crafted frame whose source MAC is FOREIGN (not our self-STA and
not our AP), `WDI_STATableFindStaidByAddr(ADDR2)` fails and the frame is dropped
with `return WDI_STATUS_E_NOT_ALLOWED` (observed on device: kernel log
"WDI_STATableFindStaidByAddr failed", firmware txCompleteStatus never fires).

This patch: in that self-STA branch, when the ADDR2 lookup fails for a
MANAGEMENT frame, fall back to an active BSS's bcast STA index (same proven
mechanism as patch 0006) instead of dropping. The 802.11 header (addr1/addr2/
addr3 + type/subtype) is still DMA'd to firmware verbatim, so the crafted
(spoofed) source MAC goes on air; only the DPU keying/bookkeeping uses our real
session's station. DATA frames keep the original drop (normal networking safe).

Result: injection of a mgmt frame with ANY source MAC should transmit on air
(the one remaining identity constraint lifted), on the user's OWN hardware.

Usage:
  python3 0012-hackerphone-arbitrary-source-mac.py <wlan_qct_wdi_dp.c>
Idempotent; fails loudly if the anchor is not found exactly once.
Requires the self-STA branch's failure-trace to be present (stock prima).
"""
import sys

MARKER = "HACKERPHONE 0012"

# Unique marker line inside the self-STA (HAL_SELF_STA_PER_BSS) branch.
TRACE = ('WPAL_TRACE(eWLAN_MODULE_DAL_DATA, eWLAN_PAL_TRACE_LEVEL_ERROR, '
         '"WDI_STATableFindStaidByAddr failed");')

# The exact drop we replace (the FIRST one after TRACE).
DROP = "return WDI_STATUS_E_NOT_ALLOWED;"

REPLACEMENT = (
    "/* HACKERPHONE 0012 (rev2 spoofMac-style): arbitrary SOURCE MAC (addr2) mgmt\n"
    "                 * injection. The self-STA TX path keys the descriptor to ADDR2\n"
    "                 * (expected to be our own self MAC). A crafted mgmt frame with a\n"
    "                 * FOREIGN source MAC makes this lookup fail. For MGMT frames, key the\n"
    "                 * descriptor instead to the PEER AP's unicast STA (found via the\n"
    "                 * active session's macBSSID) -- a REAL unicast station the firmware\n"
    "                 * knows and which is proven to radiate mgmt frames (deauth with\n"
    "                 * addr2=AP went on air). addr1/2/3 are DMA'd verbatim, so the\n"
    "                 * spoofed source stays on air (same idea as the native spoofMac path\n"
    "                 * for probe-req). rev1 used bcastStaIdx and the firmware refused it\n"
    "                 * (txCompleteStatus=0); a bcast STA is not accepted for a crafted\n"
    "                 * unicast-source frame. Data frames keep the drop. */\n"
    "                if(ucType == WDI_MAC_MGMT_FRAME)\n"
    "                {\n"
    "                  wpt_uint8  _hp12BssI;\n"
    "                  WDI_Status _hp12St = WDI_STATUS_E_NOT_ALLOWED;\n"
    "                  for(_hp12BssI = 0; _hp12BssI < WDI_MAX_BSS_SESSIONS; _hp12BssI++)\n"
    "                  {\n"
    "                    if(pWDICtx->aBSSSessions[_hp12BssI].bInUse)\n"
    "                    {\n"
    "                      _hp12St = WDI_STATableFindStaidByAddr( pWDICtx,\n"
    "                                  pWDICtx->aBSSSessions[_hp12BssI].macBSSID, &ucStaId );\n"
    "                      if(WDI_STATUS_SUCCESS == _hp12St)\n"
    "                        break;\n"
    "                    }\n"
    "                  }\n"
    "                  if(WDI_STATUS_SUCCESS != _hp12St)\n"
    "                    return WDI_STATUS_E_NOT_ALLOWED;\n"
    "                }\n"
    "                else\n"
    "                {\n"
    "                  return WDI_STATUS_E_NOT_ALLOWED;\n"
    "                }"
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0012-hackerphone-arbitrary-source-mac.py <wlan_qct_wdi_dp.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    ti = src.find(TRACE)
    if ti < 0:
        sys.exit("FATAL: self-STA failure trace anchor not found")
    if src.find(TRACE, ti + 1) >= 0:
        sys.exit("FATAL: self-STA failure trace anchor is not unique")

    di = src.find(DROP, ti)
    if di < 0:
        sys.exit("FATAL: drop statement not found after the trace anchor")

    src = src[:di] + REPLACEMENT + src[di + len(DROP):]

    if MARKER not in src:
        sys.exit("FATAL: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (arbitrary-source-mac 0012): %s" % path)


if __name__ == "__main__":
    main()
