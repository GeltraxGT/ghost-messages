# Ghost Messages — binding build contract

> **Research toy — not secure messaging.** This project demonstrates protocol
> mechanics. It has not been audited and must not protect real secrets.

## Product

Ghost Messages explores messages designed to disappear:

1. an RSW-style repeated-squaring time-lock puzzle makes opening require a
   chosen amount of sequential work, while the creator can construct it
   quickly using the factorisation trapdoor;
2. a fresh sender ephemeral X25519 key and a recipient one-time prekey bind
   each envelope to one recipient key that is consumed and deleted on use;
3. a relay mailbox can claim an envelope only once and sweeps expired
   envelopes;
4. after expiry or a successful claim, an honest relay/recipient pair no
   longer retains the material needed to decrypt a retained ciphertext.

Plainly: cryptography cannot stop a recipient copying plaintext, a private
key, or an envelope before deletion. Time-locking is not trusted deletion.

## Package and public API

Package name: `ghost_messages`. Python standard library only.

Slice A owns:

- `ghost_messages/__init__.py`
- `ghost_messages/core.py`
- `ghost_messages/mailbox.py`
- `tests/test_core.py`
- `tests/test_mailbox.py`

Required public names, exported from `ghost_messages`:

- `GhostError`
- `Envelope`
- `OneTimePrekey`
- `RelayMailbox`
- `RecipientVault`
- `seal_message`
- `open_envelope`
- `solve_time_lock`
- `calibrate_iterations`

Required behaviour:

```python
prekey = OneTimePrekey.generate()
envelope = seal_message(
    b"meet at dawn",
    recipient_public_key=prekey.public_key,
    recipient_prekey_id=prekey.prekey_id,
    delay_iterations=10_000,
    ttl_seconds=300,
    associated_data=b"room-7",
)
plaintext = open_envelope(envelope, recipient_private_key=prekey.private_key)
```

- `Envelope` is JSON-serialisable through `to_dict()` / `from_dict()` and
  `to_json()` / `from_json()`.
- Envelope fields include version, message id, recipient prekey id, sender
  ephemeral public key, puzzle modulus/base/iterations, wrapped message key,
  nonce, ciphertext, tag, created-at and expires-at timestamps, and
  associated data. Binary values are base64 in JSON.
- `open_envelope` accepts `now=None` and an optional progress callback
  `progress(done, total)`. It rejects expired envelopes before doing the
  sequential work.
- Tampering with ciphertext, tag, wrapped key, puzzle parameters, timestamps,
  identities, or associated data must fail authentication rather than return
  plaintext.
- Wrong recipient keys fail. Invalid versions, malformed base64, negative or
  absurd iteration counts, and inconsistent timestamps raise `GhostError`.
- `solve_time_lock(modulus, base, iterations, progress=None) -> int` performs
  exactly `iterations` sequential squarings.
- `calibrate_iterations(target_seconds, modulus_bits=1024) -> int` returns a
  positive bounded estimate and documents that hardware speed varies.
- `RecipientVault.issue_prekey(ttl_seconds=...)` creates and stores a one-time
  private key. `consume(prekey_id)` returns it exactly once and deletes it.
  Expired prekeys are burned by `sweep_expired(now=None)`.
- `RelayMailbox.deposit(envelope)`, `claim(message_id, now=None)`, and
  `sweep_expired(now=None)` implement read-once relay semantics. A second
  claim fails; expired envelopes cannot be claimed.
- X25519 must follow RFC 7748 and include the RFC test vector in tests.
- The AEAD-style payload construction is encrypt-then-MAC using
  HMAC-SHA256-derived keys/streams. It must be labelled a research
  composition, not a standard AEAD.
- Tests use small puzzle parameters and must remain fast in CI.

## CLI and benchmark

Slice B owns:

- `ghost_messages/cli.py`
- `ghost_messages/__main__.py`
- `benchmarks/bench.py`
- `tests/test_cli.py`
- `tests/test_benchmark.py`

CLI contract:

```text
python -m ghost_messages keygen --out recipient.json
python -m ghost_messages seal --recipient recipient.json --message TEXT \
    --delay-iterations N --ttl-seconds S --out envelope.json
python -m ghost_messages inspect --envelope envelope.json
python -m ghost_messages open --recipient recipient.json --envelope envelope.json
python -m ghost_messages bench --iterations 0,1000,10000 --modulus-bits 1024
```

- Exit codes: `0` success, `2` expected protocol/user error, `1` unexpected
  failure.
- `keygen` writes a clearly labelled private-key JSON file and warns on
  stderr. It must not print the private key.
- `seal` reads only the public fields from the recipient file.
- `open` never prints key material.
- Benchmark output is JSON and includes modulus bits, iterations, lock time,
  unlock/solve time, envelope bytes, and methodology/caveats. Lock timing
  must distinguish puzzle construction from one-time prime/modulus generation
  if both are measured.
- Benchmark tests use tiny parameters and validate schema, not wall-clock
  performance thresholds.

## Specification and demo

Slice C owns:

- `SPEC.md`
- `web/index.html`
- `web/ghost.css`
- `web/ghost.js`
- `tests/test_web_contract.py`

`SPEC.md` is RFC-style and includes abstract, terminology, protocol overview,
envelope format, time-lock construction, ephemeral key agreement, mailbox
state machine, expiry/read-once semantics, security considerations, threat
model, limitations, and future work. It must state plainly:

- time-locking is not trusted deletion;
- a recipient can copy plaintext or keys before deletion;
- a relay that secretly retains an envelope and obtains the recipient private
  key can decrypt;
- expiry is enforced by honest state deletion and API checks, not by physics;
- the implementation is unaudited and parameters are demonstrative.

The static demo is self-contained (no external resources), starts with a
loading state, lets a visitor seal a demo ghost, watch sequential-work
progress, open it once, and see it dissolve/burn. If browser cryptography is
simplified, label the demo simulation honestly. It must carry the research
toy banner, keyboard-accessible controls, reduced-motion support, and
designed empty/error states.

## Integration

The coordinator owns final `README.md`, recorded benchmark results,
screenshots/GIF under `docs/screenshots/`, GitHub Pages, and final
verification. Every PR merges only after green CI on Python 3.10 and 3.12.
No backdating, no fabricated benchmark results, no credentials in the repo.
