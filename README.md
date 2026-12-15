# Public signing keys

Orillo's public signing keys, one directory per product, so that anyone can check what Orillo signed on their own machine, with no call to Orillo. This repository's `main` accepts signed commits only, and refuses a force push and its own deletion, so its history shows every change made to a list.

## placket

`placket/keys.json` lists the public keys that sign the receipts of placket-hosted, the hosted placket service. Under placket's protocol 0.2 every receipt is signed twice, over the same bytes, by a pair of keys: an Ed25519 key, which names the service, and an ML-DSA-87 key. Both keys of a pair are listed, each in an entry of its own. A key is added when the service starts signing with it, and is never removed: a retired key stays listed, so an export it signed still verifies. Each entry:

| Member | What it is |
|---|---|
| `key` | An Ed25519 key, `ed25519:` and its 64 lower-case hex digits, as each Accord's founding set names its mediator; or an ML-DSA-87 key by its key id, `ml-dsa-87:` and the 64 lower-case hex digits of the SHA-256 of its 2,592 bytes, as each receipt's ML-DSA-87 signature names it. |
| `algorithm` | `ed25519` or `ml-dsa-87`, as `key` starts. |
| `publicKey` | An ML-DSA-87 key's public key, its 2,592 bytes as 5,184 lower-case hex digits, whose SHA-256 is its key id; absent for an Ed25519 key, whose reference is its public key. It is the last 2,592 bytes of the DER form of the public key the key manager gives. |
| `environment` | `staging` or `production`: the service the key signs for. |
| `validFrom` | The first day the service signs with it. |
| `retiredAt` | The day the service stopped signing with it; absent while it signs. |
| `compromisedAt` | The day the key was found compromised; absent unless it was. A receipt under it counts only if an export you kept before already held it. |

To add an ML-DSA-87 key, make its entry from the key's public key in PEM form with `sh placket/ml-dsa-87-entry.sh <public-key.pem>`, which prints the `key` and the `publicKey` to put in it. It needs OpenSSL 3.5 or later: an older one, such as Ubuntu 24.04's 3.0, or the LibreSSL of macOS, reads the key as nothing and still exits 0. On macOS, use Homebrew's `openssl@3`, named in `OPENSSL`: `OPENSSL="$(brew --prefix openssl@3)/bin/openssl" sh placket/ml-dsa-87-entry.sh <public-key.pem>`. The script stops with a message, and prints no entry, unless the public key it extracts is exactly 2,592 bytes.

`placket/check-list-grows.sh` checks that the list is well formed, each ML-DSA-87 key's id the SHA-256 of its public key, and that it holds every key, retirement and compromise any earlier commit held, unchanged, on either side of every merge. Run it in a clone with the whole history, with `git`, `jq`, and one of `sha256sum`, `shasum` and `openssl`: `sh placket/check-list-grows.sh`.

### Checking an export

`placket/verify-export.sh` checks an export of a placket-hosted journal with placket's open verifier, [placket](https://github.com/orilloai/placket) of protocol 0.2, `jq`, `curl`, and one of `sha256sum`, `shasum` and `openssl`. It needs placket `v0.2.0` or a later version, and says which it needs when given an older one. Install it with Go 1.27.5 or later: `go install github.com/orilloai/placket/cmd/placket@v0.2.0`. Go puts it in `GOBIN` if you set it, or else in the `bin` directory of the first entry of `GOPATH`, which may be off your `PATH`; the first line below names that directory, `go env GOBIN`, or the `bin` of `GOPATH`'s first entry when `GOBIN` is not set, and `--placket` names the placket in it, so that the script checks with the one you installed. A placket on your `PATH`, of a version the script accepts, needs no `--placket`. A placket built from a tarball of its source, outside a clone of its repository, names no version, and the script refuses it. The script fetches `placket/keys.json` from this repository, over HTTPS, and never takes a key from the export; `--keys <file>` checks against a copy of the list you keep instead. It takes your tenant's id, as the service's console shows it, with `--tenant`. Keep the script in a directory of its own, and unpack each export into a new, empty directory apart from it:

```sh
bin=$(go env GOBIN); [ -n "$bin" ] || bin="$(go env GOPATH | cut -d: -f1)/bin"
mkdir ../export-now
tar xzf ~/Downloads/placket-export-<time>.tar.gz -C ../export-now
sh verify-export.sh --placket "$bin/placket" --tenant <your tenant's id> ../export-now/placket-export
sh verify-export.sh --placket "$bin/placket" --tenant <your tenant's id> --earlier ../export-before/placket-export ../export-now/placket-export
```

The script uses no list any entry of which is not well formed. For each Accord of the export, `placket verify` checks, under the pair's public keys as the list holds them, that both keys of the pair sign its key record, that every receipt is signed by both, well formed and chained, and that every decision is one the Accord's terms let its decider make. The script checks that both keys of each Accord's pair are on the list, the ML-DSA-87 key with the public key the founding set names; that one of the Accord's bindings names the line of your tenant's server it is filed under, as an identity the service issued, held as a commitment that one of the openings in the Accord's `identities/` opens; that each Accord of a line is pinned by the next, except where the next is signed by another pair, as after a signing key is replaced; and, with `--earlier`, that the export holds every Accord and receipt the earlier one held, unchanged. It refuses a key list, an earlier export, a placket or itself found inside the export, and an export that holds a link. A key found compromised, either key of a pair, counts only for what an earlier export you kept held.

### What a check shows, and what it does not

A check that passes shows that each receipt in the export was signed by both keys of a pair on this list, that each Accord is of a line of the tenant you named, and that the receipts of each Accord are chained, none missing between its first and its last. It does not show that the export holds every receipt the service signed: receipts cut off the start or the end of a line still verify. Nor does it show what a wrapped server did with a call it was sent. It does not compare a retired key's `retiredAt` with the day an Accord was founded: it prints the day the key was retired, for you to compare.
