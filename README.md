# Ghost Messages

> **Research toy — not secure messaging.** Ghost Messages is an unaudited
> protocol prototype with demonstrative parameters. Do not protect real
> secrets with it.

What if a message could be opened only after doing a chosen amount of
sequential work, only with a one-time recipient key, and only before it
expires — after which an honest relay and recipient no longer retain the
material needed to decrypt it?

Ghost Messages is a small Python-standard-library experiment in that idea:
an RSW-style repeated-squaring time-lock, fresh ephemeral X25519 key
agreement against a recipient one-time prekey, an AEAD-style
encrypt-then-MAC research composition, and read-once mailbox/vault state
machines.

**Live demo:** https://geltraxgt.github.io/ghost-messages/  
**Protocol specification:** [SPEC.md](SPEC.md)  
**Build contract:** [CONTRACT.md](CONTRACT.md)

![Ghost Messages demo](docs/screenshots/demo.png)

![A ghost message opening once and dissolving](docs/screenshots/ghost-dissolve.gif)

The browser demo is an honestly labelled simulation: it performs real
repeated squaring, but with a demonstrative prime modulus and simplified
keystream. It is not identical to the Python protocol and is not production
secure.

## How it works

1. The recipient issues a one-time X25519 prekey. The private half stays in
   the recipient vault; only the public half and prekey id go to the sender.
2. The sender generates a fresh ephemeral X25519 keypair and a random
   message key.
3. The sender creates an RSW-style time-lock puzzle. Knowing the modulus
   factorisation lets the sender compute the puzzle solution quickly through
   the trapdoor; the opener must perform the chosen number of sequential
   squarings.
4. The message key is wrapped using key material derived from both the
   X25519 shared secret and the time-lock solution. Solving the puzzle alone
   is not enough, and holding the recipient key alone is not enough.
5. The payload uses an HMAC-SHA256 encrypt-then-MAC research composition.
   The tag binds the ciphertext and every envelope header field, including
   puzzle parameters, identities, timestamps, and associated data.
6. A relay mailbox can claim the envelope exactly once. The recipient vault
   consumes the one-time private key exactly once. Expired envelopes and
   prekeys are swept and burned.

After an honest claim or expiry, the relay no longer has the envelope and
the recipient no longer has the one-time private key. A retained ciphertext
therefore cannot be decrypted by that honest pair. That sentence has sharp
edges; see [Honest limits](#honest-limits).

## Quickstart

Python 3.10 or newer; no third-party dependencies.

```python
from ghost_messages import OneTimePrekey, open_envelope, seal_message

prekey = OneTimePrekey.generate()

envelope = seal_message(
    b"meet at dawn",
    recipient_public_key=prekey.public_key,
    recipient_prekey_id=prekey.prekey_id,
    delay_iterations=10_000,
    ttl_seconds=300,
    associated_data=b"room-7",
)

plaintext = open_envelope(
    envelope,
    recipient_private_key=prekey.private_key,
)
assert plaintext == b"meet at dawn"
```

For read-once state handling, use `RecipientVault` and `RelayMailbox` so the
private key and envelope are each consumed exactly once rather than merely
passed around as values.

## CLI

```bash
python -m ghost_messages keygen --out recipient.json

python -m ghost_messages seal \
  --recipient recipient.json \
  --message "meet at dawn" \
  --delay-iterations 10000 \
  --ttl-seconds 300 \
  --associated-data room-7 \
  --out envelope.json

python -m ghost_messages inspect --envelope envelope.json
python -m ghost_messages open \
  --recipient recipient.json \
  --envelope envelope.json \
  --progress
```

`keygen` writes private key material to a labelled `0600` file and warns on
stderr; it never prints the private key. `inspect` prints safe metadata only.
The CLI does not delete the recipient file after opening — delete that
one-time prekey file yourself. Exit codes are `0` success, `2` expected
protocol/user error, and `1` unexpected failure.

## Benchmark: lock and unlock cost vs sequential work

Recorded 2026-12-12 on the build VM with
`python -m ghost_messages bench --iterations 0,1000,10000,50000,100000 --modulus-bits 1024 --repeats 5`.
Raw data: [benchmarks/results.json](benchmarks/results.json).

| Sequential squarings | Lock, median | Unlock, median | Puzzle solve only | Envelope JSON |
|---:|---:|---:|---:|---:|
| 0 | 0.267 s | 0.002 s | <0.001 s | 1,229 B |
| 1,000 | 0.258 s | 0.008 s | 0.005 s | 1,231 B |
| 10,000 | 0.250 s | 0.096 s | 0.058 s | 1,233 B |
| 50,000 | 0.317 s | 0.588 s | 0.586 s | 1,232 B |
| 100,000 | 0.300 s | 0.987 s | 0.894 s | 1,233 B |

Methodology, plainly: each row seals and opens a 64-byte message five times
through the core API and reports medians. `lock_seconds` is total
`seal_message` wall time and includes per-envelope prime/modulus generation,
trapdoor puzzle construction, key agreement, and encryption; the core API
does not expose those phases separately, so no invented split is reported.
Prime generation dominates lock time and makes it noisy. `unlock_seconds`
includes expiry checking, sequential squaring, pure-Python X25519, and
authentication/decryption. `solve_seconds` isolates repeated squaring on the
parameters read back from the sealed envelope.

Iteration counts are work requirements, not trusted clock delays. Faster
hardware opens sooner; hardware speed varies. A 1024-bit modulus is far below
modern RSA guidance and is used only to keep this toy fast.

Reproduce with:

```bash
python -m ghost_messages bench \
  --iterations 0,1000,10000,50000,100000 \
  --modulus-bits 1024 \
  --repeats 5
```

## Screenshots

| Sealed envelope | Opened once | Burned; second open refused |
|---|---|---|
| ![Sealed ghost envelope](docs/screenshots/sealed.png) | ![Ghost message revealed and burning](docs/screenshots/revealed.png) | ![Burned ghost and refused second open](docs/screenshots/burned.png) |

## Honest limits

- **Time-locking is not trusted deletion.** It imposes sequential work; it
  does not prove that copies were destroyed.
- **A recipient can copy plaintext, the private key, or the envelope before
  deletion.** No cryptography in this repository can stop screenshots,
  photographs, or a modified client.
- **Expiry relies on honest deletion and API checks, not physics.** Someone
  who retained both envelope and recipient private key can ignore the clock
  and decrypt later.
- **A relay that secretly retains an envelope and later obtains the
  recipient private key can decrypt.** The server-cannot-decrypt property
  assumes the relay never had that private key and honestly deletes the
  envelope on claim/expiry.
- The payload construction is an AEAD-style research composition, not a
  standard AEAD. The implementation is unaudited, pure Python, and not
  constant-time.
- Parameters are demonstrative. In particular, the default 1024-bit puzzle
  modulus is not a production security parameter.
- There is no identity system, contact discovery, metadata protection,
  multi-device synchronisation, backup/recovery story, or protection against
  a compromised endpoint.
- The browser demo is a labelled simulation, not the Python protocol running
  unchanged in the page.

For real messaging, use a maintained, audited protocol and implementation
such as Signal Protocol libraries, MLS, or age/libsodium-based tools chosen
for the actual threat model.

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite covers RFC 7748 X25519 vectors, seal/open round-trips, tampering
with every authenticated envelope field, wrong keys, expiry before sequential
work, malformed envelopes, vault/mailbox exactly-once semantics, CLI exit
codes and key-material handling, benchmark schema, specification honesty, and
the web demo contract. CI runs Python 3.10 and 3.12.

## What it could become

- A verifiable-delay-function variant with proofs that the sequential work
  was performed correctly.
- Threshold key-release schedules where several independent servers must
  cooperate before expiry, reducing single-relay trust.
- Forward-secret group channels using MLS-style epochs plus per-message
  time-locks.
- Hardware-backed one-time keys and deletion attestations, with the limits of
  attestation stated as plainly as the limits here.
- A second implementation against [SPEC.md](SPEC.md) to find ambiguities the
  reference implementation cannot see in itself.

## Licence

MIT. See [LICENSE](LICENSE).
