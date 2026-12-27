#!/bin/sh
# A signature carried inside a program file: [program][PKCS#7 signature][8 hex digits: its length][WPMUSIG1].
# Linux ignores the extra bytes, so the program runs as before.
#   elfsig.sh attach FILE SIGNATURE    put a detached signature inside FILE
#   elfsig.sh split  FILE OUTDIR       write OUTDIR/program and OUTDIR/signature.p7
#   elfsig.sh verify FILE ROOT.pem     check that FILE is unchanged and signed by us
set -eu
MAGIC=WPMUSIG1
signer=${ELFSIG_SIGNER:-CN=Rick Bird}
die() { echo "elfsig: $*" >&2; exit 1; }
signed() { [ "$(tail -c 8 "$1")" = "$MAGIC" ]; }
split() {
  signed "$1" || die "$1 carries no signature"
  hex=$(tail -c 16 "$1" | head -c 8)
  case $hex in *[!0-9a-f]*) die "$1: damaged signature length" ;; esac
  len=$((0x$hex)); total=$(($(wc -c < "$1")))
  [ "$len" -gt 0 ] && [ "$len" -le $((total - 16)) ] || die "$1: damaged signature length"
  head -c $((total - 16 - len)) "$1" > "$2/program"
  tail -c $((len + 16)) "$1" | head -c "$len" > "$2/signature.p7"
}
case ${1:-} in
  attach)
    signed "$2" && die "$2 is already signed"
    [ -s "$3" ] || die "$3 is empty or missing"
    len=$(($(wc -c < "$3")))
    cat "$3" >> "$2"; printf '%08x%s' "$len" "$MAGIC" >> "$2" ;;
  split) mkdir -p "$3"; split "$2" "$3" ;;
  verify)
    openssl version | grep -q '^OpenSSL ' || die "needs OpenSSL, not $(openssl version)"
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    split "$2" "$tmp"
    # Azure's signing certificates live for days, so the date check is off; the chain and the name are checked.
    openssl cms -verify -binary -inform DER -in "$tmp/signature.p7" -content "$tmp/program" \
      -CAfile "$3" -purpose any -no_check_time -signer "$tmp/signer.pem" -out /dev/null || die "$2: BAD signature"
    who=$(openssl x509 -in "$tmp/signer.pem" -noout -subject -nameopt RFC2253)
    case ",${who#subject=}," in *",$signer,"*) ;; *) die "$2: signed by someone else: $who" ;; esac
    echo "$2: genuine, $who" ;;
  *) die "usage: elfsig.sh attach|split|verify" ;;
esac
