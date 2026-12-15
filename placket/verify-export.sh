#!/bin/sh
# verify-export.sh checks an export of a placket-hosted journal on your own machine, with placket's
# open verifier and jq, and no call to the service.
#
# Usage: sh verify-export.sh --tenant <id> [--keys <keys.json>] [--earlier <export>] [--placket <path>] <export>
#
#   <export>            the directory an export's archive unpacks to, placket-export
#   --tenant <id>       your tenant's id, as the service's console shows it, never as the export
#                       names it: every Accord of the export must be of a line of this tenant's
#   --keys <file>       a copy you keep of the service's list of public signing keys, never one from
#                       the export. By default the script fetches the list, over HTTPS, from the
#                       public repository it is published in, and needs curl. A key the list marks
#                       compromised vouches only for receipts the --earlier export already held
#   --earlier <export>  an export you kept before this one: this one must hold every Accord and every
#                       receipt it held, unchanged, and extend each of its lines
#   --placket <path>    the placket binary, of the version named needed below or a later one; by
#                       default the placket on the PATH. Install it with Go:
#                         go install github.com/orilloai/placket/cmd/placket@v0.2.0
#                       with Go 1.27.5 or later. Go puts it in GOBIN if you set it, or else in
#                       the bin directory of GOPATH's first entry: name it with --placket unless
#                       that directory is on your PATH. A placket built from a tarball of its source,
#                       outside a clone of its repository, names no version, and the script refuses
#                       it
#
# Every receipt is signed twice, over the same bytes, by a pair of keys: an Ed25519 key, which names
# the service, and an ML-DSA-87 key, under placket's protocol 0.2. It uses no list any entry of which
# is not well formed. For each Accord of each line it checks that both keys of the pair its founding
# set names are on the list, the ML-DSA-87 key's public key as the list holds it; with `placket
# verify`, under the pair's public keys as the list holds them, that the pair's key record is signed
# by both keys, that every receipt is signed by both, well formed and chained, and that every decision
# is one the Accord's terms let its decider make, every member's sealed terms opened; that one of the
# Accord's bindings names the tenant's line of the server the Accord is filed under, as an identity the
# service issued and checked, held as a commitment that an opening of the export's opens; and that
# each Accord of a line is pinned by the next, by its close, unless the next is signed by another pair.
# A receipts file must end with a line feed. An Accord that holds no receipt is checked, but no key
# signed it: it is named as unsigned, and not counted as verified. It prints what it checked and exits
# 0, or prints why it refuses the export and exits 1. A usage or tool error, or a key list not well
# formed, exits 2.
set -eu
# Patterns and tr read bytes alike in every locale.
LC_ALL=C
export LC_ALL

# say prints its arguments as one line of printable ASCII: any other byte as \x and its hex, and a
# backslash doubled, so that a name or a value taken from an export shows as what it is, and cannot
# move the cursor, start a line, or erase what is printed before it.
say() {
	printf '%s' "$*" | od -An -v -tu1 | awk '
		{ for (i = 1; i <= NF; i++) { b = $i + 0
			if (b == 92) printf "\\\\"
			else if (b >= 32 && b <= 126) printf "%c", b
			else printf "\\x%02x", b } }
		END { printf "\n" }'
}

usage() {
	say "usage: sh verify-export.sh --tenant <id> [--keys <keys.json>] [--earlier <export>] [--placket <path>] <export>" >&2
	exit 2
}

refuse() {
	say "refused: $*" >&2
	exit 1
}

tool() {
	say "error: $*" >&2
	exit 2
}

# published is where the service's list of public signing keys is published, in a public repository
# whose history shows every change to it.
published="https://raw.githubusercontent.com/orilloai/public-signing-keys/main/placket/keys.json"

# needed is the version of placket's open verifier that checks receipts of placket's protocol 0.2: the
# release the service signs with, which go install names by its version. A later version checks them
# too.
needed=v0.2.0
# install is how to install it.
install="go install github.com/orilloai/placket/cmd/placket@$needed (Go 1.27.5 or later)"

# atleast reports whether the version $1 is $2 or later, by the order of semantic versions, its build
# metadata ignored. A version that is not v and three numbers, and at most a pre-release and build
# metadata, is not.
atleast() {
	printf '%s\n%s\n' "$1" "$2" | awk '
		function valid(v) { return v ~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/ }
		function number(a) { return a ~ /^(0|[1-9][0-9]*)$/ }
		function id(a, b) {
			if (number(a) && number(b)) return (a + 0 < b + 0) ? -1 : (a + 0 > b + 0)
			if (number(a)) return -1
			if (number(b)) return 1
			return (a "" < b "") ? -1 : (a "" > b "")
		}
		function order(x, y,   i, xp, yp, xc, yc, xi, yi, n, m, c) {
			sub(/\+.*/, "", x); sub(/\+.*/, "", y)
			xp = ""; yp = ""
			i = index(x, "-"); if (i) { xp = substr(x, i + 1); x = substr(x, 1, i - 1) }
			i = index(y, "-"); if (i) { yp = substr(y, i + 1); y = substr(y, 1, i - 1) }
			split(substr(x, 2), xc, "."); split(substr(y, 2), yc, ".")
			for (i = 1; i <= 3; i++) if (xc[i] + 0 != yc[i] + 0) return (xc[i] + 0 < yc[i] + 0) ? -1 : 1
			if (xp == "" || yp == "") return (xp == yp) ? 0 : (xp == "" ? 1 : -1)
			n = split(xp, xi, "."); m = split(yp, yi, ".")
			for (i = 1; i <= n && i <= m; i++) { c = id(xi[i], yi[i]); if (c) return c }
			return (n < m) ? -1 : (n > m)
		}
		NR == 1 { have = $0 }
		NR == 2 { need = $0 }
		END { exit !(NR == 2 && valid(have) && order(have, need) >= 0) }'
}

keys="" earlier="" placket="placket" export="" tenant="" tenantgiven=""
while [ $# -gt 0 ]; do
	case "$1" in
	--tenant) [ $# -ge 2 ] || usage; tenant="$2" tenantgiven=1; shift 2 ;;
	--keys) [ $# -ge 2 ] || usage; keys="$2"; shift 2 ;;
	--earlier) [ $# -ge 2 ] || usage; earlier="$2"; shift 2 ;;
	--placket) [ $# -ge 2 ] || usage; placket="$2"; shift 2 ;;
	-*) usage ;;
	*) [ -z "$export" ] || usage; export="$1"; shift ;;
	esac
done
[ -n "$export" ] || usage
[ -n "$tenantgiven" ] || usage
# A tenant's id names the subject of its lines' identities as it is, with no byte to escape.
case "$tenant" in '' | *[!A-Za-z0-9_-]*) tool "--tenant takes your tenant's id, as the service's console shows it" ;; esac
[ "${#tenant}" -le 64 ] || tool "--tenant takes your tenant's id, as the service's console shows it"
[ -d "$export/lines" ] || tool "$export is not an export: it has no lines directory"
[ -z "$keys" ] || [ -f "$keys" ] || tool "cannot read the key list $keys"
[ -n "$keys" ] || command -v curl >/dev/null 2>&1 || tool "curl is not installed: install it, or give a copy of the key list you keep with --keys"
command -v jq >/dev/null 2>&1 || tool "jq is not installed"
command -v "$placket" >/dev/null 2>&1 || tool "placket is not installed: install placket $needed or later, with $install, or name it with --placket"
version=$("$placket" version 2>/dev/null | sed -n 1p) || true
version=${version#version }
atleast "$version" "$needed" ||
	tool "this export's receipts are of placket's protocol 0.2: the script needs placket $needed or later, and $placket is ${version:-not placket}: install it with $install"
# SHA-256 names an ML-DSA-87 key by its id, and opens the commitment to an identity.
if command -v sha256sum >/dev/null 2>&1; then
	sha="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
	sha="shasum -a 256"
elif command -v openssl >/dev/null 2>&1; then
	sha="openssl dgst -sha256 -r"
else
	tool "none of sha256sum, shasum and openssl is installed: the script needs one, for SHA-256"
fi

real() { (CDPATH= cd -P -- "$1" && pwd -P); }
exportdir=$(real "$export")

# An export, and an earlier one, holds files and directories only: a link in either could point the
# check at a file it does not mean to read.
odd=$(find "$export" ! -type f ! -type d -print 2>/dev/null | sed -n 1p)
[ -z "$odd" ] || refuse "$odd is neither a file nor a directory: an export holds no link"
if [ -n "$earlier" ] && [ -d "$earlier" ]; then
	odd=$(find "$earlier" ! -type f ! -type d -print 2>/dev/null | sed -n 1p)
	[ -z "$odd" ] || refuse "$odd is neither a file nor a directory: an earlier export holds no link"
fi

# within reports whether the path $1 is inside the export, by where it is or by what it is: a link,
# hard or symbolic, to a file of the export is inside it too.
within() {
	if [ -d "$1" ]; then
		d=$(real "$1")
	else
		d=$(real "$(dirname "$1")")
	fi
	case "$d/" in "$exportdir"/*) return 0 ;; esac
	[ -e "$1" ] || return 1
	ino=$(ls -iLd -- "$1" | awk '{print $1}')
	find "$exportdir" -inum "$ino" -exec test "$1" -ef {} \; -print 2>/dev/null | grep -q .
}

# Nothing the check trusts may come from the export it checks, or the export could vouch for itself:
# not the key list, nor an earlier export, nor this script or placket.
[ -z "$keys" ] || ! within "$keys" || refuse "the key list $keys is inside the export: take it from where the service publishes it"
if [ -n "$earlier" ]; then
	[ -d "$earlier/lines" ] || tool "$earlier is not an export: it has no lines directory"
	within "$earlier" && refuse "the earlier export $earlier is inside the export it is to check"
	case "$exportdir/" in "$(real "$earlier")"/*) refuse "the export is inside the earlier export $earlier" ;; esac
fi
within "$0" && refuse "this script is inside the export: take it from where the service publishes it"
placketpath=$(command -v "$placket")
within "$placketpath" && refuse "$placket is inside the export: install placket apart from it"

# The list is read once, so what is checked is what was read: the copy given, or the list as it is
# published, and never a list the export holds.
if [ -n "$keys" ]; then
	list=$(cat -- "$keys") || tool "cannot read the key list $keys"
	source=$keys
else
	list=$(curl -fsS --proto =https --max-filesize 1048576 --max-time 60 "$published") ||
		tool "cannot fetch the key list from $published: give a copy of it you keep with --keys"
	source=$published
fi
# The list is one object, of one member, keys, a list of entries, each of a key, no key twice. An
# entry names an Ed25519 key by its reference, ed25519: and its 64 lower-case hex digits, or an
# ML-DSA-87 key by its key id, ml-dsa-87: and the 64 lower-case hex digits of the SHA-256 of its public
# key, which the entry holds as publicKey, its 2,592 bytes as 5,184 lower-case hex digits; with its
# algorithm, as the key starts; staging or production; the day it signs from; and the days it was
# retired and found compromised, if it was, neither before it; and nothing else. A list any entry of
# which is otherwise is not used at all, so no entry it holds can be read but as it is published.
why=$(printf '%s' "$list" | jq -rs '
	def day: type == "string" and test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}\\z") and
		(split("-") | map(tonumber) as [$y, $m, $d] | $m >= 1 and $m <= 12 and $d >= 1 and
			$d <= [31, (if ($y % 4 == 0 and $y % 100 != 0) or $y % 400 == 0 then 29 else 28 end), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][$m - 1]);
	def after($from): day and . >= $from;
	if length != 1 then "it is not one JSON value"
	else .[0] |
	if type != "object" or keys != ["keys"] then "it is not an object of one member, keys"
	elif (.keys | type) != "array" then "its keys are not a list"
	else first(.keys[] |
		if type != "object" then "an entry is not an object"
		elif (keys - ["algorithm", "compromisedAt", "environment", "key", "publicKey", "retiredAt", "validFrom"]) != [] then
			"an entry has a member that is not one of a key"
		elif (.key | type == "string" and test("\\A(ed25519|ml-dsa-87):[0-9a-f]{64}\\z")) | not then
			"an entry names a key that is not ed25519: or ml-dsa-87: and 64 lower-case hex digits"
		elif .algorithm != (.key | split(":")[0]) then "\(.key) is not named of its algorithm"
		elif .algorithm == "ml-dsa-87" and ((.publicKey | type == "string" and test("\\A[0-9a-f]{5184}\\z")) | not) then
			"\(.key) has no public key of 5,184 lower-case hex digits"
		elif .algorithm == "ed25519" and has("publicKey") then "\(.key) has a public key apart from its reference"
		elif .environment != "staging" and .environment != "production" then "\(.key) signs for neither staging nor production"
		elif (.validFrom | day) | not then "\(.key) has no first day, as YYYY-MM-DD"
		elif has("retiredAt") and (.validFrom as $f | .retiredAt | after($f) | not) then
			"\(.key) is retired on no day, or before its first day"
		elif has("compromisedAt") and (.validFrom as $f | .compromisedAt | after($f) | not) then
			"\(.key) is found compromised on no day, or before its first day"
		else empty end)
		// (if ([.keys[].key] | length) != ([.keys[].key] | unique | length) then "a key is listed twice" else "" end)
	end end' 2>/dev/null) || tool "the key list $source is not a list of keys"

# Nothing the check writes goes inside the export: each key record placket is given is written here.
tmp=$(mktemp -d 2>/dev/null) || tool "cannot make a directory of its own for the check"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 2' HUP INT TERM

# sha256 prints the SHA-256 of the bytes the hex digits on its standard input spell, as 64 lowercase hex
# digits.
sha256() {
	bytes=$(awk '{ for (i = 1; i < length($0); i += 2)
		printf "\\%03o", (index("0123456789abcdef", substr($0, i, 1)) - 1) * 16 + index("0123456789abcdef", substr($0, i + 1, 1)) - 1 }')
	# shellcheck disable=SC2059 # the format is the bytes, each an octal escape
	printf "$bytes" | $sha | cut -c1-64
}

# hexof prints the bytes of its arguments as lowercase hex.
hexof() { printf '%s' "$*" | od -An -v -tx1 | tr -d ' \n'; }

# entry prints member $2 of the list's entry for key $1, or nothing. The list names each key once, so
# whether a key is listed, its public key, and the days it was retired and found compromised are each
# read from that one entry, as it was checked.
entry() {
	printf '%s' "$list" | jq -r --arg k "$1" --arg m "$2" '[.keys[] | select(.key == $k)][0][$m] // ""'
}

[ -z "$why" ] || tool "the key list $source is not well formed: $why"
# Each ML-DSA-87 key's id is the SHA-256 of the public key its entry holds.
for k in $(printf '%s' "$list" | jq -r '.keys[] | select(.algorithm == "ml-dsa-87") | .key'); do
	[ "ml-dsa-87:$(entry "$k" publicKey | sha256)" = "$k" ] ||
		tool "the key list $source is not well formed: $k is not the key id of the public key its entry holds"
done
[ "$(printf '%s' "$list" | jq '.keys | length')" -gt 0 ] || refuse "the key list $source holds no key"
say "key list: $source"
say "tenant: $tenant"

full="conforms: every decision is one this Accord let its decider make"
accords=0 receipts=0 lines=0 used="" unsigned=""

# onlist refuses the Accord of directory $1 unless the key list holds key $2, and unless an earlier
# export the person kept held it as it is, when the list marks the key compromised.
onlist() {
	[ "$(entry "$2" key)" = "$2" ] ||
		refuse "$1 is signed by key $2, which the key list does not hold"
	# A key found compromised signs nothing that has standing, but what an export the person kept
	# before it was found already held: this Accord, founded the same, with the same receipts.
	compromised=$(entry "$2" compromisedAt)
	if [ -n "$compromised" ]; then
		rel=${1#"$export"/}
		[ -n "$earlier" ] && [ -f "$earlier/$rel/founding.json" ] && [ -f "$earlier/$rel/receipts.jsonl" ] &&
			cmp -s "$earlier/$rel/founding.json" "$1/founding.json" &&
			cmp -s "$earlier/$rel/receipts.jsonl" "$1/receipts.jsonl" ||
			refuse "$1 is signed by key $2, found compromised on $compromised: only receipts an earlier export you kept held under it count, given with --earlier"
	fi
}

# verify checks one Accord's directory, of the line of server $2, under the pair of keys the key list
# holds for it, and sets vid to its id, vkey to its keys, and vsigned to 1 when it holds a receipt the
# keys signed, or 0.
verify() {
	dir="$1" server="$2"
	for f in receipts.jsonl founding.json acceptances.json; do
		[ -f "$dir/$f" ] || refuse "$dir has no $f"
	done
	# Every receipt ends with a line feed: placket leaves a last line without one unchecked.
	if [ -s "$dir/receipts.jsonl" ] && [ "$(tail -c 1 "$dir/receipts.jsonl" | od -An -tx1 | tr -d ' \n')" != "0a" ]; then
		refuse "$dir/receipts.jsonl does not end with a line feed: its last receipt is cut short"
	fi
	key=$(jq -r '.mediator.actor | strings' "$dir/founding.json" 2>/dev/null) || refuse "$dir/founding.json is not a founding set"
	# A key is named as the list names one: ed25519: and 64 hex digits.
	case "$key" in ed25519:*) ;; *) refuse "$dir names a mediator that is not a key" ;; esac
	hex=${key#ed25519:}
	case "$hex" in *[!0-9a-f]*) refuse "$dir names a mediator that is not a key" ;; esac
	[ "${#hex}" -eq 64 ] || refuse "$dir names a mediator that is not a key"
	onlist "$dir" "$key"
	# The pair's ML-DSA-87 key, as the founding set names it, is named on the list by its key id, the
	# SHA-256 of its 2,592 bytes, and the list holds those bytes too.
	pub=$(jq -r '.mediator.keys | objects | .["ml-dsa-87"] | strings' "$dir/founding.json" 2>/dev/null) || pub=""
	case "$pub" in '' | *[!0-9a-f]*) refuse "$dir names no ML-DSA-87 key of its mediator's pair: its receipts are not of placket's protocol 0.2" ;; esac
	[ "${#pub}" -eq 5184 ] || refuse "$dir names no ML-DSA-87 key of its mediator's pair: its receipts are not of placket's protocol 0.2"
	mlkey="ml-dsa-87:$(printf '%s\n' "$pub" | sha256)"
	onlist "$dir" "$mlkey"
	# placket is given the pair's key record made of the keys as the list holds them, and the founding
	# set's two signatures of it: it checks that both keys sign the record, and that the set holds this
	# record, so every receipt is checked under the listed keys.
	jq -cS --arg a "$key" --arg p "$(entry "$mlkey" publicKey)" '{actor: $a, "ml-dsa-87": $p, sig: .mediator.keys.sig}' \
		"$dir/founding.json" >"$tmp/keys.json" 2>/dev/null || refuse "$dir names no key record of its mediator's pair"

	# The Accord is of the tenant's line of server: one of its bindings names that line, as an identity
	# the mediator issued and checked, held as a commitment, the SHA-256 of a salt and the identity's
	# canonical bytes, which the salt of one of the Accord's openings of its identities opens.
	want=$(hexof "{\"issuer\":\"$key\",\"subject\":\"tenant:$tenant/wrapper:$server\"}")
	named=$(jq -r --arg m "$key" '.bindings | arrays | .[] | objects | .identity | objects | select(.checker == $m) | .commitment | strings' "$dir/founding.json" 2>/dev/null) || named=""
	of=""
	for o in "$dir"/identities/*.identity.json; do
		[ -f "$o" ] && [ -n "$named" ] || continue
		salt=$(jq -r '.salt | strings' "$o" 2>/dev/null) || continue
		case "$salt" in '' | *[!0-9a-f]*) continue ;; esac
		[ "${#salt}" -eq 64 ] || continue
		if printf '%s\n' "$named" | grep -Fqx -- "sha256:$(printf '%s%s\n' "$salt" "$want" | sha256)"; then
			of=1
			break
		fi
	done
	[ -n "$of" ] || refuse "$dir is not of a line of tenant $tenant: no binding of its names the line of server $server"

	set -- --receipts "$dir" --mediator "$tmp/keys.json" --founding "$dir/founding.json"
	for o in "$dir"/openings/*.json; do
		[ -f "$o" ] && set -- "$@" --open "$o"
	done
	out=$("$placket" verify "$@" --json 2>/dev/null) || true
	ok=$(printf '%s' "$out" | jq -r --arg full "$full" 'if .exit == 0 and .conforms == $full and (.terms | startswith("terms: checked")) then .accord else "" end' 2>/dev/null) || ok=""
	if [ -z "$ok" ]; then
		why=$(printf '%s' "$out" | jq -r '(.detail // []) | join(" ")' 2>/dev/null) || why=""
		refuse "$dir does not verify under keys $key and $mlkey${why:+: $why}"
	fi
	n=$(printf '%s' "$out" | jq -r '.receiptCount')
	case "$n" in '' | *[!0-9]*) refuse "$dir does not verify under keys $key and $mlkey: placket counted no receipts" ;; esac
	vid=$ok vkey="$key $mlkey" vsigned=0
	# An Accord's keys sign its receipts, and nothing else of it: an Accord of no receipt is checked,
	# but no signature of the keys' vouches for it.
	[ "$n" -gt 0 ] || return 0
	vsigned=1
	receipts=$((receipts + n))
	for k in $key $mlkey; do
		case " $used " in *" $k "*) ;; *) used="$used $k" ;; esac
	done
}

for line in "$export"/lines/*; do
	[ -d "$line" ] || continue
	# A line is named by its server's id, so that no name can change what the script prints.
	name=${line##*/}
	case "$name" in '' | *[!A-Za-z0-9_-]*) refuse "a line of the export is named otherwise than by a server's id" ;; esac
	[ "${#name}" -le 64 ] || refuse "a line of the export is named otherwise than by a server's id"
	signedLine=0
	places=$(ls "$line" | grep -E '^[1-9][0-9]*$' | sort -n) || true
	[ -n "$places" ] || refuse "$line holds no Accord"
	[ "$(ls "$line" | wc -l)" -eq "$(printf '%s\n' "$places" | wc -l)" ] || refuse "$line holds something that is not an Accord"
	prev="" prevID="" prevKey=""
	for p in $places; do
		dir="$line/$p"
		verify "$dir" "$name"
		id=$vid key=$vkey
		if [ "$vsigned" -eq 1 ]; then
			accords=$((accords + 1)) signedLine=1
		else
			unsigned="$unsigned${dir#"$export"/}
"
		fi
		if [ -n "$prev" ]; then
			[ "$p" -eq $((prev + 1)) ] || refuse "$line has no Accord at $((prev + 1))"
			follows=$(jq -r '.policy.supersedes.accord // ""' "$dir/founding.json")
			if [ -n "$follows" ]; then
				[ "$follows" = "$prevID" ] || refuse "$dir follows another Accord than the one before it in its line"
				"$placket" verify --receipts "$line/$prev" --accord "$prevID" --founding "$line/$prev/founding.json" \
					--superseded-by "$dir/founding.json" --successor-accord "$id" --successor-acceptances "$dir/acceptances.json" \
					>/dev/null 2>&1 || refuse "$dir does not pin the close of the Accord before it in its line"
			elif [ "$key" = "$prevKey" ]; then
				refuse "$dir follows nothing, though the Accord before it in its line is signed by the same keys"
			fi
		fi
		prev=$p prevID=$id prevKey=$key
	done
	lines=$((lines + signedLine))
done
[ -n "$unsigned" ] || [ "$lines" -gt 0 ] || echo "the export holds no line: the service had kept no receipt for you"

# An earlier export: every Accord it held is here, founded the same, and holds every receipt it held,
# unchanged and in order, at its start.
if [ -n "$earlier" ]; then
	for dir in "$earlier"/lines/*/*; do
		[ -d "$dir" ] || continue
		rel=${dir#"$earlier"/}
		now="$export/$rel"
		[ -d "$now" ] || refuse "the earlier export holds $rel, and this one does not"
		cmp -s "$dir/founding.json" "$now/founding.json" || refuse "$rel is founded otherwise than in the earlier export"
		size=$(wc -c <"$dir/receipts.jsonl" | tr -d ' ')
		head -c "$size" "$now/receipts.jsonl" | cmp -s - "$dir/receipts.jsonl" ||
			refuse "$rel does not hold the receipts the earlier export held, unchanged and in order"
	done
	echo "extends: every Accord and receipt of the earlier export, unchanged"
fi

say "verified: $accords Accords in $lines lines, $receipts receipts, signed by:$used"
printf '%s' "$unsigned" | while IFS= read -r u; do
	say "unsigned: $u holds no receipt, so no key signed it, and it is not counted as verified"
done
for k in $used; do
	say "key $k is the service's $(entry "$k" environment) key, valid from $(entry "$k" validFrom)"
	retired=$(entry "$k" retiredAt)
	[ -z "$retired" ] || say "key $k was retired on $retired"
	compromised=$(entry "$k" compromisedAt)
	[ -z "$compromised" ] || say "key $k was found compromised on $compromised: only the receipts the earlier export held under it were taken"
done
echo "not claimed: that this export holds every receipt the service signed; what the wrapped servers did with a call they were sent."
