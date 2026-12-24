#!/usr/bin/env python3
"""
HACKERPHONE patch 0011 - /proc/hp_shoot: channel 0 = inject with NO ROC.

WHY: every hp_shoot write (patch 0009) issues a fresh sme_RemainOnChannel (SME
command 0x80001) to park the radio. Firing many shots piles those commands up
faster than they drain -> "[E:SME] Out of command buffer.... command (0x80001)
stuck" -> next sme_RemainOnChannel returns fail -> "Fatal error on wcnss!" ->
vos_watchdog_wlan_shutdown -> kernel panic -> auto-reboot. Proven from pstore
dmesg-ramoops (ROUND 14). Contrast: patch 0010 /proc/hp_beacon uses ONE ROC + an
in-kernel loop and ran 480 frames with no crash.

FIX: when we are ASSOCIATED on the target channel, the radio is ALREADY parked
there by the association, so the ROC is unnecessary. This patch makes a channel
byte of 0 mean "skip sme_RemainOnChannel, just inject on the current channel".
Channel 1..14 keeps the old ROC behaviour (session-less use). With chan==0 no
0x80001 command is ever queued, so the SME command buffer cannot be exhausted
however many shots are fired -> stable sustained injection while associated.

Modifies the hp_shoot_write body added by patch 0009, in wlan_hdd_main.c, AFTER
0009 (and 0010). Idempotent; fails loudly if the anchor is not found exactly once.

Usage: python3 0011-hackerphone-shoot-noroc-associated.py <wlan_hdd_main.c>
"""
import sys

MARKER = "HACKERPHONE 0011"

OLD = (
    '   rc = sme_RemainOnChannel(s->hHal, s->sessionId, chan, 2000,\n'
    '                            hp_roc_cb, a, FALSE);\n'
    '   printk(KERN_ERR "HACKERPHONE_SHOOT: sme_RemainOnChannel=%d\\n", (int)rc);\n'
    '   schedule_delayed_work(&s->dwork, msecs_to_jiffies(700));'
)

NEW = (
    '   /* HACKERPHONE 0011: chan==0 => NO ROC. When associated on the target\n'
    '    * channel the radio is already parked, so skip sme_RemainOnChannel\n'
    '    * (cmd 0x80001) entirely -> its command buffer can never be exhausted\n'
    '    * by repeated shots (that path panicked wcnss; see ROUND 14). chan 1..14\n'
    '    * keeps the old ROC behaviour for session-less injection. */\n'
    '   if (chan != 0) {\n'
    '      rc = sme_RemainOnChannel(s->hHal, s->sessionId, chan, 2000,\n'
    '                               hp_roc_cb, a, FALSE);\n'
    '      printk(KERN_ERR "HACKERPHONE_SHOOT: sme_RemainOnChannel=%d\\n", (int)rc);\n'
    '      schedule_delayed_work(&s->dwork, msecs_to_jiffies(700));\n'
    '   } else {\n'
    '      printk(KERN_ERR "HACKERPHONE_SHOOT: chan=0 -> NO ROC, inject on current channel\\n");\n'
    '      schedule_delayed_work(&s->dwork, msecs_to_jiffies(10));\n'
    '   }'
)


def apply_once(src, old, new, label):
    n = src.count(old)
    if n != 1:
        sys.exit("FATAL: anchor %s found %d times (expected 1)" % (label, n))
    return src.replace(old, new, 1)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: 0011-hackerphone-shoot-noroc-associated.py <wlan_hdd_main.c>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        src = f.read()

    if MARKER in src:
        print("ALREADY PATCHED: %s" % path)
        return
    if "HACKERPHONE 0009" not in src:
        sys.exit("FATAL: patch 0009 must be applied first (hp_shoot not found)")

    src = apply_once(src, OLD, NEW, "hp_shoot ROC block")

    if MARKER not in src:
        sys.exit("FATAL: marker missing after apply")

    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(src)
    print("PATCHED (shoot no-ROC 0011): %s" % path)


if __name__ == "__main__":
    main()
