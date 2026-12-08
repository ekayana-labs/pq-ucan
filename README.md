# pq-ucan

[![CI](https://github.com/ekayana-labs/pq-ucan/actions/workflows/main.yml/badge.svg)](https://github.com/ekayana-labs/pq-ucan/actions/workflows/main.yml)
[![crates.io](https://img.shields.io/crates/v/pq-ucan.svg)](https://crates.io/crates/pq-ucan)
[![docs.rs](https://img.shields.io/docsrs/pq-ucan)](https://docs.rs/pq-ucan)
[![MSRV](https://img.shields.io/crates/msrv/pq-ucan)](Cargo.toml)
[![license](https://img.shields.io/crates/l/pq-ucan)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ekayana-labs/pq-ucan/badge)](https://scorecard.dev/viewer/?uri=github.com/ekayana-labs/pq-ucan)

UCAN 1.0 for Rust. It covers delegation, invocation, the policy language
and validation of a proof chain at execution time. Post-quantum keys are
one more algorithm.

- One chain may mix `did:key` principals of any supported algorithm.
- A decoded token keeps its bytes. Signatures and CIDs are checked over
  what was received.
- The DAG-CBOR codec is strict in both directions.
- A rejected chain names the hop and the rule.

| Algorithm | `did:key` | Varsig | Feature      |
|-----------|-----------|--------|--------------|
| Ed25519   | `z6Mk...` | spec   | `ed25519`    |
| ES256     | `zDn...`  | spec   | `p256`       |
| ES256K    | `zQ3s...` | spec   | `secp256k1`  |
| ML-DSA-44 / 65 / 87 (FIPS 204) | registered multicodec | provisional | `ml-dsa` |

The core is `no_std` with `alloc`. `std` adds the system clock and the
system random source. `ml-dsa` needs a C toolchain for `aws-lc-rs`.

## How it works

![A delegation chain from Alice to Bob to Carol, the layout of a token, the signature algorithms and signing paths, and the twelve validation checks](docs/pq-ucan.svg)

A UCAN is a signed token that grants a capability.

1. Alice owns a resource. She delegates `/crud` to Bob.
2. Bob holds an ML-DSA-65 key. He delegates `/crud/read` to Carol under a
   policy that limits the path to `/photos/*`.
3. Carol invokes `/crud/read` on Alice's resource. Her invocation names
   both delegations by CID in `prf`.
4. Alice's executor runs `Validator::validate` on the invocation.

Each token is signed by its own issuer. One chain can carry classical and
post-quantum signatures.

The validator runs the twelve checks in the diagram, in order. A failure
names the hop and the rule. A success returns a `Proof`. Act on the
`Proof`, never on the bare invocation.

## Use

```rust
use pq_ucan::{
    command::Command,
    crypto::{ed25519::Ed25519Keypair, Signer},
    delegation::{Delegation, Subject},
    invocation::Invocation,
    nonce::Nonce,
    time::Timestamp,
    validate::{MemoryStore, Validator},
};

let mut rng = pq_ucan::rng::system();
let alice = Ed25519Keypair::generate(&mut rng);
let bob = Ed25519Keypair::generate(&mut rng);
let now = Timestamp::from_unix(1_800_000_000)?;

// Alice lets Bob read from her store for an hour.
let grant = Delegation::builder(bob.did(), Subject::Did(alice.did()), Command::parse("/crud/read")?)
    .nonce(Nonce::random(&mut rng))
    .expires_at(now.plus_seconds(3600))
    .sign(&alice)?;

// Bob exercises it.
let invocation = Invocation::builder(alice.did(), Command::parse("/crud/read")?)
    .proof(*grant.cid())
    .nonce(Nonce::random(&mut rng))
    .expires_at(now.plus_seconds(60))
    .sign(&bob)?;

// Alice validates the chain before acting on it.
let mut store = MemoryStore::new();
store.insert(grant);
let proof = Validator::new(&store, now)
    .executor(&alice.did())
    .validate(&invocation)?;
```

A builder takes no issuer. The signer's DID is the issuer. A token whose
`iss` does not match its key cannot exist. A builder signs only after an
expiry and a nonce are set.

### A key held elsewhere

A wallet or a browser may hold the key. `prepare` returns the exact bytes
to sign. `assemble` builds the token from the signature. The result is
byte for byte what `sign` produces.

```rust
# use pq_ucan::{command::Command, crypto::{ed25519::Ed25519Keypair, Algorithm, Signer},
#     delegation::{Delegation, Subject}, did::KeyResolver, nonce::Nonce, time::Timestamp};
# let mut rng = pq_ucan::rng::system();
# let wallet = Ed25519Keypair::generate(&mut rng);
# let bob = Ed25519Keypair::generate(&mut rng);
# let now = Timestamp::from_unix(1_800_000_000)?;
let unsigned = Delegation::builder(bob.did(), Subject::Did(wallet.did()), Command::parse("/crud/read")?)
    .nonce(Nonce::random(&mut rng))
    .expires_at(now.plus_seconds(3600))
    .prepare(wallet.did(), Algorithm::Ed25519)?;
// ... the wallet signs `unsigned.signing_bytes()` ...
# let signature = wallet.sign(unsigned.signing_bytes())?;
let grant = Delegation::assemble(unsigned.signing_bytes(), signature.as_bytes())?;
grant.verify(&KeyResolver)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

### A wallet that signs only text

A Solana wallet's `signMessage` refuses binary input. It cannot sign the
DAG-CBOR payload. `prepare_with` takes a header that names DAG-JSON. It
returns the payload's canonical DAG-JSON text to sign.

```rust
# use pq_ucan::{command::Command, crypto::{ed25519::Ed25519Keypair, Algorithm, Signer},
#     delegation::{Delegation, Subject}, did::KeyResolver, nonce::Nonce, time::Timestamp,
#     varsig::{Encoding, Header}};
# let mut rng = pq_ucan::rng::system();
# let wallet = Ed25519Keypair::generate(&mut rng);
# let bob = Ed25519Keypair::generate(&mut rng);
# let now = Timestamp::from_unix(1_800_000_000)?;
let text = Header::new(Algorithm::Ed25519).with_encoding(Encoding::DagJson);
let unsigned = Delegation::builder(bob.did(), Subject::Did(wallet.did()), Command::parse("/crud/read")?)
    .nonce(Nonce::random(&mut rng))
    .expires_at(now.plus_seconds(3600))
    .prepare_with(wallet.did(), text)?;
// ... the wallet signs `unsigned.signing_bytes()`, JSON that starts `{"h":` ...
# let signature = wallet.sign(unsigned.signing_bytes())?;
let grant = Delegation::assemble(unsigned.signing_bytes(), signature.as_bytes())?;
grant.verify(&KeyResolver)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

The token is still DAG-CBOR on the wire. Its CID is taken over those
bytes. The header tells a verifier to check the signature over the text
form. UCAN 1.0 signs DAG-CBOR. Other implementations may refuse these
tokens. See [docs/wire-format.md](docs/wire-format.md#signing-as-text).

### Decoding

Tokens are bytes. `Delegation::decode` and `Invocation::decode` accept the
released `ucan/...@1.0.0` tags.
`decode_with(DecodeOptions::STRICT.release_candidate_tags(true))` also
accepts the `-rc.1` tags that rs-ucan and the JavaScript implementation
emit.

## Optional checks

The validator checks the chain by default. Switch these on one at a time.

```rust
let proof = Validator::new(&store, now)
    .executor(&alice.did())
    .replay_guard(&mut seen)
    .revocations(&revoked)
    .max_proofs(8)
    .validate(&invocation)?;
```

- `revocations` refuses a chain that holds a revoked delegation. The store
  answers only whether a CID is revoked for a chain. Run a `/ucan/revoke`
  invocation through `Validator::check_revocation` before you record it.
  See [docs/validation.md](docs/validation.md#taking-a-revocation-in).
- `max_proofs` is your own limit on chain length. UCAN sets none in the
  token.

`like` compares text, as the specification requires. `/data/h1/*` matches
`/data/h1/../../../etc/passwd`. Refuse a path argument that is not in
normal form before you validate. See
[docs/validation.md](docs/validation.md#paths).

## Documents

- [docs/design.md](docs/design.md) covers the decisions behind the crate.
- [docs/wire-format.md](docs/wire-format.md) covers the envelope, varsig
  headers, payload layouts, CIDs and `did:key`.
- [docs/validation.md](docs/validation.md) covers the validation pipeline
  and the policy language, rule by rule.
- [docs/roadmap.md](docs/roadmap.md) lists what is not here yet.

## Status

Pre-release.

- The wire format follows UCAN 1.0.0. It interoperates with the working
  group's fixtures.
- The ML-DSA varsig headers are provisional until the varsig registry
  assigns tags. They are self-describing. Use them where you control both
  ends.
- The crate has had no external audit.

## Acknowledgments

UCAN is the work of the [UCAN working group](https://github.com/ucan-wg).

- The specifications were written by Brooklyn Zelenka, Irakli
  Gozalishvili, Daniel Holmgren, Philipp Krüger, Hugo Dias and Zeeshan
  Lakhani.
- Varsig was written by Brooklyn Zelenka, Irakli Gozalishvili, Hugo Dias,
  Joel Thorstensson and Quinn Wilton.
- [rs-ucan](https://github.com/ucan-wg/rs-ucan), by Brooklyn Zelenka,
  Christopher Joel and contributors, is the reference Rust implementation.
  This crate learned the wire format there. Its fixtures are the
  interoperability vectors here.

pq-ucan is written from the specifications. It takes different positions
on principal typing, canonical form and validation. See
[docs/design.md](docs/design.md#relation-to-rs-ucan).

## License

MIT
