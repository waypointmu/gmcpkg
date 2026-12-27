#!/bin/sh
# A signature carried inside a Linux program: [program][signature block][8 hex digits: its length][ELFSIG01].
# Linux ignores the extra bytes, so the program runs as before. The block is text: a PEM "ELF SIGNATURE"
# (RSA, SHA-256, over the program) followed by the PEM certificates that Azure Artifact Signing signed with.
#   elfsig.sh sign   FILE              sign FILE and put the signature inside it (needs `az login`)
#   elfsig.sh release DIR              sign every Linux (ELF) program in DIR, also those inside its .tar.gz files
#   elfsig.sh split  FILE OUTDIR       write OUTDIR/program, signature.bin and chain.pem
#   elfsig.sh verify FILE [ROOT.pem]   check that FILE is unchanged and signed by us
set -eu
MAGIC=ELFSIG01
# the code Artifact Signing puts in every certificate of our verified identity (the certificates change every few days)
publisher=${ELFSIG_PUBLISHER:-1.3.6.1.4.1.311.97.259263392.563377701.452804647.716827516}
api=${ELFSIG_ENDPOINT:-https://eus.codesigning.azure.net}/codesigningaccounts/${ELFSIG_ACCOUNT:-waypointmu-signing}/certificateprofiles/${ELFSIG_PROFILE:-windows-public-profile}
version=api-version=2024-06-15
die() { echo "elfsig: $*" >&2; exit 1; }
signed() { [ "$(tail -c 8 "$1")" = "$MAGIC" ]; }
openssl version | grep -q '^OpenSSL ' || die "needs OpenSSL, not $(openssl version)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

split() { # file outdir
  signed "$1" || die "$1 carries no signature"
  hex=$(tail -c 16 "$1" | head -c 8)
  case $hex in *[!0-9a-f]*) die "$1: damaged signature length" ;; esac
  len=$((0x$hex)); total=$(($(wc -c < "$1")))
  [ "$len" -gt 0 ] && [ "$len" -le $((total - 16)) ] || die "$1: damaged signature length"
  head -c $((total - 16 - len)) "$1" > "$2/program"
  tail -c $((len + 16)) "$1" | head -c "$len" > "$2/block"
  sed -n '/BEGIN ELF SIGNATURE/,/END ELF SIGNATURE/p' "$2/block" | sed '/-----/d' | openssl base64 -d > "$2/signature.bin"
  sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "$2/block" > "$2/chain.pem"
}

sign() { # file
  signed "$1" && die "$1 is already signed"
  token=$(az account get-access-token --resource https://codesigning.azure.net --query accessToken -o tsv)
  digest=$(openssl dgst -sha256 -binary "$1" | openssl base64 -A)
  id=$(printf '{"signatureAlgorithm":"RS256","digest":"%s"}' "$digest" |
    curl -fsS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' --data-binary @- "$api:sign?$version" | jq -r .id)
  tries=0
  while :; do
    curl -fsS -H "Authorization: Bearer $token" "$api/sign/$id?$version" > "$tmp/answer"
    case $(jq -r .status "$tmp/answer") in
      Succeeded) break ;;
      NotStarted | InProgress | Running) ;;
      *) die "signing failed: $(jq -r .status "$tmp/answer")" ;;
    esac
    tries=$((tries + 1)); [ "$tries" -lt 60 ] || die "signing timed out"; sleep 2
  done
  {
    echo '-----BEGIN ELF SIGNATURE-----'
    jq -r .result.signature "$tmp/answer" | tr -d '\r\n' | fold -w 64; echo
    echo '-----END ELF SIGNATURE-----'
    # the service answers with base64 of a base64 PKCS#7 certificate bundle
    jq -r .result.signingCertificate "$tmp/answer" | openssl base64 -d -A | tr -d '\r\n' | openssl base64 -d -A |
      openssl pkcs7 -inform DER -print_certs | sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p'
  } > "$tmp/block"
  len=$(($(wc -c < "$tmp/block")))
  cat "$tmp/block" >> "$1"; printf '%08x%s' "$len" "$MAGIC" >> "$1"
}

is_elf() { [ "$(head -c 4 "$1" | od -An -tx1 | tr -d ' ')" = 7f454c46 ]; }

sign_tree() { # every unsigned ELF file under $1 (links are left as they are)
  find "$1" -type f > "$tmp/list.$2"
  while IFS= read -r f; do
    if is_elf "$f" && ! signed "$f"; then sign "$f"; echo "signed $f"; fi
  done < "$tmp/list.$2"
}

release() { # dir
  n=0
  for a in "$1"/*.tar.gz; do
    [ -f "$a" ] || continue
    n=$((n + 1)); mkdir "$tmp/x$n"
    tar -C "$tmp/x$n" -xzf "$a"
    sign_tree "$tmp/x$n" "$n"
    # shellcheck disable=SC2046
    tar -C "$tmp/x$n" -czf "$a" $(ls -A "$tmp/x$n")
  done
  for f in "$1"/*; do
    if [ -f "$f" ] && is_elf "$f" && ! signed "$f"; then sign "$f"; echo "signed $f"; fi
  done
}

case ${1:-} in
  sign) sign "$2" ;;
  release) release "$2" ;;
  split) mkdir -p "$3"; split "$2" "$3" ;;
  verify)
    split "$2" "$tmp"
    root=${3:-$(dirname "$0")/signing-root.pem}
    # the signing certificate is the one in the bundle that carries our publisher code
    awk -v d="$tmp" '/BEGIN CERTIFICATE/{n++} n{print > (d "/cert" n ".pem")}' "$tmp/chain.pem"
    leaf=
    for c in "$tmp"/cert*.pem; do
      if openssl x509 -in "$c" -noout -ext extendedKeyUsage | tr ',' '\n' | tr -d ' ' | grep -qx "$publisher"; then leaf=$c; fi
    done
    [ -n "$leaf" ] || die "$2: not signed by us"
    # Azure's signing certificates live for days, so the date is not checked; the chain to the root is.
    openssl verify -no_check_time -purpose any -CAfile "$root" -untrusted "$tmp/chain.pem" "$leaf" > /dev/null || die "$2: certificate does not lead to the trusted root"
    openssl x509 -in "$leaf" -noout -pubkey > "$tmp/public.pem"
    openssl dgst -sha256 -verify "$tmp/public.pem" -signature "$tmp/signature.bin" "$tmp/program" > /dev/null || die "$2: BAD signature"
    echo "$2: genuine, $(openssl x509 -in "$leaf" -noout -subject -nameopt RFC2253)" ;;
  *) die "usage: elfsig.sh sign|release|split|verify" ;;
esac
