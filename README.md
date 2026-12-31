# cl-stack-vodozemac

A Common Lisp binding of [vodozemac](https://github.com/matrix-org/vodozemac),
the Olm and Megolm library of Matrix: accounts, one-to-one sessions, group
sessions, device verification (SAS), and their storage. The native library ships
as [cl-repository](https://github.com/egao1980/cl-repository) platform overlays
and is loaded at ASDF load.

| | |
|--|--|
| ASDF | `cl-stack-vodozemac` |
| GHCR | `ghcr.io/egao1980/cl-systems/cl-stack-vodozemac:<vodozemac-ver>.<rev>` |
| Upstream | vodozemac **0.12.0** from crates.io, unchanged, with `libolm-compat` and `low-level-api` |
| Tracks | [egao1980/cl-stack#1460](https://github.com/egao1980/cl-stack/issues/1460) |

This is the cryptography only. Uploading keys, checking their signatures against
the devices of a user, and sharing room keys are the work of a Matrix client.

## Platforms

| OS | Arch | Built on |
|----|------|--------|
| linux (glibc) | amd64, arm64 | Ubuntu 22.04 |
| darwin | arm64, amd64 | macOS, for 11.0 and later |
| windows | amd64 | MSVC, static C runtime |

## Use

Olm, between two devices:

```lisp
(use-package :cl-stack-vodozemac)

(with-handles ((alice (make-account))
               (bob (make-account)))
  ;; Bob publishes a one-time key, Alice fetches it.
  (generate-one-time-keys bob 1)
  (let ((key (cdr (first (account-one-time-keys bob)))))
    (mark-keys-as-published bob)
    (with-handles ((outbound (create-outbound-session
                              alice (account-curve25519-key bob) key)))
      (multiple-value-bind (type body) (olm-encrypt outbound "hello")
        ;; TYPE is +PRE-KEY-MESSAGE+: it makes Bob's end of the session.
        (with-handles (((inbound plaintext)
                        (create-inbound-session bob (account-curve25519-key alice) body)))
          (values type plaintext))))))   ; → 0, the octets of "hello"
```

Megolm, from one sender to a room:

```lisp
(with-handles ((sender (make-group-session)))
  (with-wiped-octets ((key (group-session-key sender)))   ; goes out over Olm
    (with-handles ((receiver (make-inbound-group-session key)))
      (group-decrypt receiver (group-encrypt sender "hello, room")))))
;; → the octets of "hello, room", and the message index 0
```

### Values

- What goes over the wire or to the server is a string of unpadded base64, as
  Matrix writes it: public keys, signatures, messages, ids, pickles, MACs.
- Secrets and plaintexts are octet vectors: secret keys, session keys, pickle
  keys, what a decryption returns. They are yours: `wipe-octets` and
  `with-wiped-octets` overwrite them. A garbage collector may have copied them.
- A plaintext or a message to sign may also be a string, taken as UTF-8.

### Handles

Accounts and sessions are native objects. `close-handle` frees one and wipes its
keys, `with-handles` does so on any exit, and a dropped one is freed some time
after a garbage collection. Each handle has a lock, so threads may share it.

### API

| | |
|--|--|
| Account | `make-account account-ed25519-key account-curve25519-key account-sign` `account-max-one-time-keys account-stored-one-time-key-count generate-one-time-keys account-one-time-keys` `generate-fallback-key account-fallback-key forget-fallback-key mark-keys-as-published` |
| Olm session | `create-outbound-session create-inbound-session session-id session-has-received-message-p olm-encrypt olm-decrypt pre-key-message-info +pre-key-message+ +normal-message+` |
| Megolm, sender | `make-group-session group-session-message-index group-session-key group-encrypt` |
| Megolm, receiver | `make-inbound-group-session import-inbound-group-session export-inbound-group-session group-decrypt first-known-index advance-inbound-group-session compare-inbound-group-sessions merge-inbound-group-sessions` |
| SAS | `make-sas sas-public-key establish-sas sas-our-public-key sas-their-public-key sas-bytes sas-emoji-indices sas-decimals sas-mac verify-sas-mac` |
| Single keys | `generate-ed25519-secret ed25519-public-key ed25519-sign ed25519-verify generate-curve25519-secret curve25519-public-key curve25519-shared-secret` |
| Storage | `pickle unpickle pickle-libolm` |
| Handles, memory | `with-handles close-handle handle-open-p wipe-octets with-wiped-octets vodozemac-version` |

Every exported name has a docstring.

`(unpickle :account text key :libolm t)` reads what the C library libolm stored,
for `:account`, `:olm-session`, `:group-session` and `:inbound-group-session`.
Such a pickle does not say which of them it is. One of another kind is refused by
its version or its size, but do not lean on that: an object read as the wrong kind
would hand its secrets out, as a session key to share for one. The key may have any
length but 0.

### Replays and equal messages

Megolm decrypts the same message every time. To notice a replay, a client
remembers which message index belongs to which event.

Never compare messages as text for that, Olm ones included. vodozemac accepts
several encodings of one message, which anybody on the way can make from it:

- The identity key in a pre-key message has an unused bit. So the `:identity-key`
  of `pre-key-message-info` need not be `string=` to the key that
  `create-inbound-session` accepts, and the two ends can have different session ids.
- A message whose encoding was changed so counts as the message: it uses up the
  message key, and a pre-key message the one-time key. The original then fails.

### Conditions

All are `vodozemac-error`s, with `vodozemac-error-operation` and
`vodozemac-error-code`, a keyword. None holds a key, a plaintext or an argument.

A backtrace does: SBCL prints the arguments of each frame, octets included. Do not
log backtraces of code that passes secrets, or keep them out of its arguments.

| Condition | When |
|--|--|
| `vodozemac-argument-error` | Refused before the library was called |
| `vodozemac-closed-error` | The handle is closed, or the SAS used up |
| `vodozemac-key-error` | A malformed or unsafe key |
| `vodozemac-message-error` | A message, signature or MAC that cannot be parsed |
| `vodozemac-verification-error` | A signature or SAS MAC that does not match |
| `vodozemac-decryption-error` | A message this session cannot decrypt: changed, seen already, too old, too far ahead |
| `vodozemac-session-error` | No session from this: unknown one-time key, another identity key |
| `vodozemac-pickle-error` | Another key, changed text, or not such a pickle |
| `vodozemac-internal-error` | A panic in the library; close the handle |

A failed decryption leaves the session as it was. With a `vodozemac-decryption-error`,
and no other, `olm-decrypt` and `group-decrypt` offer the restart `use-value`, for a
placeholder. A forged message causes that error too, so what the restart returns must
not look like something the sender wrote.

## The native library

vodozemac has no C interface: `shim/` is a small Rust library with one, and
vodozemac compiled in. It is looked for in `$CL_STACK_VODOZEMAC_NATIVE`, then
`native/` (the overlay), then `lib/<os>-<arch>/` (a checkout). To build it, with
Rust 1.96 or later:

```bash
./scripts/build-vodozemac.sh            # TARGET_ARCH=amd64 for a cross build on a Mac
```

```powershell
pwsh scripts/build-vodozemac.ps1
```

Versions and hashes of all crates are pinned in `shim/Cargo.lock`. After a change
of it, run `pwsh scripts/collect-licenses.ps1` and commit `LICENSES/`.

## Tests

```bash
cargo test --locked --manifest-path shim/Cargo.toml
cl-repo test --system cl-stack-vodozemac
```

The answers come from RFC 8032 and RFC 7748, and from the tests of libolm. The
binding is also checked against the Python package vodozemac, both ways: see
[tests/parity/](tests/parity/README.md). That is the same Rust code, so it shows
that data is handed over correctly and that versions understand each other, not
that the cryptography is right.

`tests/libolm.tsv` has a libolm pickle of each kind and version, laid out by
`shim/src/lib.rs` after libolm's sources.

Every published library is loaded and tested before the upload, on its own
platform: `.github/workflows/native.yml`.

## Licence

The Lisp and shim code is MIT. The native library contains vodozemac (Apache-2.0)
and other crates: see [NOTICE](NOTICE) and [LICENSES/](LICENSES).
