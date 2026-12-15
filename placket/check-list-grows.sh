#!/bin/sh
# check-list-grows.sh checks that keys.json, beside it, is well formed and only grows: that it holds
# every key any earlier version of it held, in any commit on either side of every merge, with the same
# algorithm, public key, environment and first day, and every retirement and compromise any version
# recorded, on the same day. Run it on every change to the list, in a clone with its whole history.
#
# Usage: sh placket/check-list-grows.sh
#
# It needs git, jq, and one of sha256sum, shasum and openssl. It prints what it checked and exits 0,
# or prints why it refuses the list and exits 1. A tool error exits 2.
set -eu
LC_ALL=C
export LC_ALL

refuse() {
	printf 'refused: %s\n' "$*" >&2
	exit 1
}

tool() {
	printf 'error: %s\n' "$*" >&2
	exit 2
}

command -v git >/dev/null 2>&1 || tool "git is not installed"
command -v jq >/dev/null 2>&1 || tool "jq is not installed"
if command -v sha256sum >/dev/null 2>&1; then
	sha="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
	sha="shasum -a 256"
elif command -v openssl >/dev/null 2>&1; then
	sha="openssl dgst -sha256 -r"
else
	tool "none of sha256sum, shasum and openssl is installed: the check needs one, for SHA-256"
fi
dir=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P) || tool "cannot find the directory of $0"
[ -f "$dir/keys.json" ] || tool "there is no keys.json beside $0"
shallow=$(git -C "$dir" rev-parse --is-shallow-repository 2>/dev/null) || tool "$dir is not in a git repository"
[ "$shallow" = false ] || tool "this clone is shallow, so the list's earliest versions are missing: fetch its whole history with git fetch --unshallow"

# The list as it is: one object, of one member, keys, a list of entries. Each entry names a key, of its
# algorithm: an Ed25519 key by its reference, or an ML-DSA-87 key by its key id, as each receipt's
# signature by it names it, with its public key, 5,184 lower-case hex digits, whose SHA-256 the id is
# (an Ed25519 key's reference is its public key); the environment it signs for, the first day it
# signs, and the days it was retired and found compromised, if it was, neither before its first day;
# and nothing else. No key is listed twice.
why=$(jq -rs '
	# A day is YYYY-MM-DD, and a day of the calendar: it reads back as it was written.
	def day: type == "string" and ((try (strptime("%Y-%m-%d") | mktime | strftime("%Y-%m-%d")) catch "") == .);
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
			elif .algorithm != (.key | split(":")[0]) then "\(.key) is not named of its algorithm, \(.key | split(":")[0])"
			elif .algorithm == "ml-dsa-87" and ((.publicKey | type == "string" and test("\\A[0-9a-f]{5184}\\z")) | not) then
				"\(.key) has no public key of 5,184 lower-case hex digits"
			elif .algorithm == "ed25519" and has("publicKey") then "\(.key) has a public key apart from its reference"
			elif .environment != "staging" and .environment != "production" then
				"\(.key) signs for an environment that is neither staging nor production"
			elif (.validFrom | day) | not then "\(.key) has no first day, as YYYY-MM-DD"
			elif has("retiredAt") and (.validFrom as $f | .retiredAt | after($f) | not) then
				"\(.key) is retired on no day, or before its first day"
			elif has("compromisedAt") and (.validFrom as $f | .compromisedAt | after($f) | not) then
				"\(.key) is found compromised on no day, or before its first day"
			else empty end)
			// (if ([.keys[].key] | length) != ([.keys[].key] | unique | length) then "a key is listed twice" else "" end)
		end
	end' "$dir/keys.json" 2>/dev/null) || refuse "keys.json is not well formed: it is not JSON"
[ -z "$why" ] || refuse "keys.json is not well formed: $why"
now=$(cat -- "$dir/keys.json")

# sha256 prints the SHA-256 of the bytes the hex digits on its standard input spell, as 64 lowercase hex
# digits.
sha256() {
	bytes=$(awk '{ for (i = 1; i < length($0); i += 2)
		printf "\\%03o", (index("0123456789abcdef", substr($0, i, 1)) - 1) * 16 + index("0123456789abcdef", substr($0, i + 1, 1)) - 1 }')
	# shellcheck disable=SC2059 # the format is the bytes, each an octal escape
	printf "$bytes" | $sha | cut -c1-64
}

# Each ML-DSA-87 key's id is the SHA-256 of the public key its entry holds.
for k in $(printf '%s' "$now" | jq -r '.keys[] | select(.algorithm == "ml-dsa-87") | .key'); do
	p=$(printf '%s' "$now" | jq -r --arg k "$k" '.keys[] | select(.key == $k) | .publicKey')
	[ "ml-dsa-87:$(printf '%s\n' "$p" | sha256)" = "$k" ] ||
		refuse "keys.json is not well formed: $k is not the key id of the public key its entry holds"
done

# Every version of the list any commit held, on either side of every merge: without --full-history
# git leaves out the side of a merge that kept the other side's list, though that side may have held a
# key the merge dropped.
commits=$(git -C "$dir" log --full-history --format=%H -- keys.json) || tool "cannot read the history of keys.json"
versions=0
for c in $commits; do
	# A commit that deleted the list held nothing.
	git -C "$dir" cat-file -e "$c:./keys.json" 2>/dev/null || continue
	was=$(git -C "$dir" show "$c:./keys.json") || tool "cannot read keys.json at commit $c"
	d=$(jq -rn --argjson was "$was" --argjson now "$now" --arg c "$c" '
		def name: gsub("[^ -~]"; "?");
		($now.keys | map({key: .key, value: .}) | from_entries) as $held
		| if ($was | type) != "object" or ($was.keys | type) != "array" then
			"is not a list of keys at commit \($c), so what it held there cannot be checked"
		else first($was.keys[] | . as $k | $held[$k.key] as $n |
			if $n == null then "drops key \($k.key | name), which commit \($c) held"
			elif [$k.algorithm, $k.publicKey, $k.environment, $k.validFrom] != [$n.algorithm, $n.publicKey, $n.environment, $n.validFrom] then
				"changes the entry of \($k.key | name) from commit \($c): its algorithm, public key, environment or first day"
			elif ($k | has("retiredAt")) and $k.retiredAt != $n.retiredAt then
				"changes the retirement of \($k.key | name) from commit \($c)"
			elif ($k | has("compromisedAt")) and $k.compromisedAt != $n.compromisedAt then
				"changes the compromise of \($k.key | name) from commit \($c)"
			else empty end) // ""
		end' 2>/dev/null) || refuse "keys.json is not a list of keys at commit $c, so what it held there cannot be checked"
	[ -z "$d" ] || refuse "keys.json $d"
	versions=$((versions + 1))
done

printf 'keys.json only grows: it holds %s keys, and every key, retirement and compromise of its %s versions in the history, as each held them\n' \
	"$(printf '%s' "$now" | jq '.keys | length')" "$versions"
