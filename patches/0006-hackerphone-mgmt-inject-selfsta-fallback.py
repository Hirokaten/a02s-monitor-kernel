#!/usr/bin/env python3
"""
HACKERPHONE patch 0006 - allow arbitrary MANAGEMENT-frame injection.

In CORE/WDI/CP/src/wlan_qct_wdi_dp.c `WDI_FillTxBd`, the TX path derives the
hardware station index from the frame's DEST (addr1), falling back to the SOURCE
(addr2) for mgmt frames. If BOTH are unknown to the HAL STA table the frame is
dropped (`return WDI_STATUS_E_NOT_ALLOWED`). That blocks injecting a crafted mgmt
frame to an arbitrary destination with an arbitrary source.

This patch: for MANAGEMENT frames only, when the lookup fails, fall back to the
self-STA index (pWDICtx->ucSelfStaId) for keying/bookkeeping instead of dropping.
The 802.11 header (addr1/addr2/addr3 + type/subtype) is still DMA'd verbatim, so
the crafted addresses go on air; only the DPU keying uses the self station.
DATA frames keep the original drop behaviour (unchanged), so normal networking is
not affected.

Lab / own-hardware research use. Usage:
  python3 0006-hackerphone-mgmt-inject-selfsta-fallback.py <wlan_qct_wdi_dp.c>
Idempotent; fails loudly if the anchor is not found exactly once.
"""
import sys

MARKER = "HACKERPHONE 0006"

ANCHOR = (
    "               //wdiStatus will be success if it found valid peerStaIdx\n"
    "               //Otherwise return failure.\n"
    "               if(WDI_STATUS_SUCCESS != wdiStatus )\n"
    "               {\n"
    "                 return WDI_STATUS_E_NOT_ALLOWED;\n"
    "               }\n"
)

REPLACEMENT = (
    "               //wdiStatus will be success if it found valid peerStaIdx\n"
    "               //Otherwise return failure.\n"
    "               if(WDI_STATUS_SUCCESS != wdiStatus )\n"
    "               {\n"
    "                 /* HACKERPHONE 0006: for mgmt injection, fall back to an active\n"
    "                  * BSS's broadcast STA index instead of dropping, so a crafted mgmt\n"
    "                  * frame with an arbitrary dest/source still transmits (addr1/2/3 go\n"
    "                  * on air verbatim; keying uses that BSS). Data frames keep the drop. */\n"
    "                 if(ucType == WDI_MAC_MGMT_FRAME)\n"
    "                 {\n"
    "                   wpt_uint8 _hpBssI;\n"
    "                   wdiStatus = WDI_STATUS_E_NOT_ALLOWED;\n"
    "                   for(_hpBssI = 0; _hpBssI < WDI_MAX_BSS_SESSIONS; _hpBssI++)\n"
    "                   {\n"
    "                     if(pWDICtx->aBSSSessions[_hpBssI].bInUse)\n"
    "                     {\n"
    "                       ucStaId = pWDICtx->aBSSSessions[_hpBssI].bcastStaIdx;\n"
    "                       wdiStatus = WDI_STATUS_SUCCESS;\n"
    "                       break;\n"
    "                     }\n"
    "                   }\n"
    "                   if(WDI_STATUS_SUCCESS != wdiStatus)\n"
    "                     return WDI_STATUS_E_NOT_ALLOWED;\n"
    "                 }\n"
    "                 else\n"
    "                 {\n"
    "                   return WDI_STATUS_E_NOT_ALLOWED;\n"
    "                 }\n"
    "               }\n"
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0006-hackerphone-mgmt-inject-selfsta-fallback.py <wlan_qct_wdi_dp.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return

    n = src.count(ANCHOR)
    if n != 1:
        sys.exit("FATAL: expected exactly 1 anchor, found %d" % n)

    src = src.replace(ANCHOR, REPLACEMENT, 1)
    if MARKER not in src:
        sys.exit("FATAL: replacement did not apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (mgmt-inject self-sta fallback 0006): %s" % path)


if __name__ == "__main__":
    main()
