#!/usr/bin/env bash
# ABI probe: compare the __versions (symbol CRC) table of a freshly built
# pronto_wlan.ko against the device's stock module reference, BY SYMBOL NAME.
# Full match = positive ABI probe only; it does NOT guarantee insmod and does
# NOT prove injection. Partial match is NOT a success.
#
# Usage: compare_modversions.sh <built_modversions.txt> <device_reference.txt> <out_report.txt>
set -u
BUILT="$1"; DEV="$2"; OUT="$3"

# Normalise to "symbol<TAB>crc", dropping comment/blank lines. Columns in the
# dumps are "0xCRC<whitespace>symbol"; re-key by symbol for name-based compare.
norm () { grep -E '^0x[0-9a-fA-F]+' "$1" | awk '{print $2"\t"$1}' | sort; }

norm "$BUILT" > /tmp/built.kv
norm "$DEV"   > /tmp/dev.kv

cut -f1 /tmp/built.kv > /tmp/built.syms
cut -f1 /tmp/dev.kv   > /tmp/dev.syms

matched=(); mismatched=(); missing=(); extra=()

# join on symbol name; report per-symbol crc comparison
while IFS=$'\t' read -r sym crc; do
  bcrc=$(awk -F'\t' -v s="$sym" '$1==s{print $2}' /tmp/built.kv)
  if [ -z "$bcrc" ]; then
    missing+=("$sym (device=$crc)")
  elif [ "$bcrc" = "$crc" ]; then
    matched+=("$sym")
  else
    mismatched+=("$sym device=$crc built=$bcrc")
  fi
done < /tmp/dev.kv

# symbols present in build but not in device reference
comm -23 /tmp/built.syms /tmp/dev.syms | while read -r s; do echo "$s"; done > /tmp/extra.syms
mapfile -t extra < /tmp/extra.syms

dev_n=$(wc -l < /tmp/dev.kv)
built_n=$(wc -l < /tmp/built.kv)

{
  echo "==================== ABI PROBE REPORT ===================="
  echo "device reference symbols : $dev_n"
  echo "built module symbols     : $built_n"
  echo "MATCHED (same CRC)       : ${#matched[@]}"
  echo "MISMATCHED (diff CRC)    : ${#mismatched[@]}"
  echo "MISSING (in device,!build): ${#missing[@]}"
  echo "EXTRA (in build,!device) : ${#extra[@]}"
  echo
  if [ "${#mismatched[@]}" -eq 0 ] && [ "${#missing[@]}" -eq 0 ] && [ "$dev_n" -eq "$built_n" ] && [ "${#extra[@]}" -eq 0 ]; then
    echo "RESULT: FULL MATCH (ABI-compatible symbol set). NOTE: positive probe only -"
    echo "        does NOT guarantee insmod and does NOT prove injection."
  else
    echo "RESULT: NOT A FULL MATCH -> NOT a successful baseline. See differences below."
  fi
  echo
  echo "---- MISMATCHED (${#mismatched[@]}) ----"; printf '%s\n' "${mismatched[@]:-(none)}"
  echo
  echo "---- MISSING in build (${#missing[@]}) ----"; printf '%s\n' "${missing[@]:-(none)}"
  echo
  echo "---- EXTRA in build (${#extra[@]}) ----"; printf '%s\n' "${extra[@]:-(none)}"
  echo
  echo "---- MATCHED (${#matched[@]}) ----"; printf '%s\n' "${matched[@]:-(none)}"
} | tee "$OUT"
