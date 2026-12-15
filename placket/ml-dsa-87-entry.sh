#!/bin/sh
# ml-dsa-87-entry.sh prints the key id and the public key of an ML-DSA-87 key, as the list names them,
# from the key's public key in PEM form, ready for an entry of keys.json.
#
# Usage: sh placket/ml-dsa-87-entry.sh <public-key.pem>
#
# It needs OpenSSL 3.5 or later, which reads ML-DSA-87 keys: an older OpenSSL, such as Ubuntu 24.04's
# 3.0, or the LibreSSL of macOS, reads one as nothing and still exits 0. On macOS, use Homebrew's
# openssl@3, with OPENSSL naming it: OPENSSL="$(brew --prefix openssl@3)/bin/openssl". It also needs
# od, tr, tail, wc and one of sha256sum, shasum and OpenSSL for SHA-256.
#
# It prints the key and its public key, one to a line, and exits 0, only when the public key is exactly
# 2,592 bytes, the last of the 2,614 bytes of the key's DER form. Otherwise it prints why it stops and
# exits 1; a usage or tool error exits 2.
set -eu
LC_ALL=C
export LC_ALL

stop() {
	printf 'stopped: %s\n' "$*" >&2
	exit 1
}

tool() {
	printf 'error: %s\n' "$*" >&2
	exit 2
}

[ $# -eq 1 ] || tool "usage: sh $0 <public-key.pem>"
pem=$1
[ -f "$pem" ] || tool "$pem is not a file"
openssl=${OPENSSL:-openssl}
command -v "$openssl" >/dev/null 2>&1 || tool "$openssl is not installed: ML-DSA-87 keys need OpenSSL 3.5 or later"
if command -v sha256sum >/dev/null 2>&1; then
	sha="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
	sha="shasum -a 256"
else
	sha="$openssl dgst -sha256 -r"
fi

version=$("$openssl" version 2>/dev/null) || tool "$openssl does not say its version"
case $version in
OpenSSL\ [0-9]*) ;;
*) stop "$openssl is $version, not OpenSSL: ML-DSA-87 keys need OpenSSL 3.5 or later (on macOS, Homebrew's openssl@3, named in OPENSSL)" ;;
esac
major=${version#OpenSSL }
minor=${major#*.}
major=${major%%.*}
minor=${minor%%[!0-9]*}
if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "${minor:-0}" -lt 5 ]; }; then
	stop "$openssl is $version: ML-DSA-87 keys need OpenSSL 3.5 or later, which an older one reads as an empty key without failing (on macOS, Homebrew's openssl@3, named in OPENSSL)"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ml-dsa-87.XXXXXX") || tool "cannot make a directory of its own"
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$openssl" pkey -pubin -in "$pem" -outform DER >"$work/der" 2>"$work/err" ||
	stop "$openssl could not read $pem as a public key: $(tr -d '\000-\010\013-\037' <"$work/err" | head -c 300)"
size=$(wc -c <"$work/der" | tr -d ' ')
[ "$size" -eq 2614 ] || stop "$pem is $size bytes in DER form, not the 2,614 of an ML-DSA-87 public key: it is not one, or $openssl cannot read it"
tail -c 2592 "$work/der" >"$work/pub"
[ "$(wc -c <"$work/pub" | tr -d ' ')" -eq 2592 ] || stop "the public key is not 2,592 bytes"
id=$($sha <"$work/pub" | cut -d ' ' -f 1)
case $id in
*[!0-9a-f]* | "") stop "cannot compute the key's SHA-256" ;;
esac
[ "${#id}" -eq 64 ] || stop "cannot compute the key's SHA-256"
hex=$(od -An -v -tx1 <"$work/pub" | tr -d ' \n')
[ "${#hex}" -eq 5184 ] || stop "the public key is not 5,184 hex digits"
printf 'key: ml-dsa-87:%s\n' "$id"
printf 'publicKey: %s\n' "$hex"
