# sip25519-km

Offline key management for SIP25519 (draft-sip-digest-auth-x25519-
ristretto255-schnorr), as a standalone, installable Python package.

`sip25519-km` contains the offline key-management side of the protocol:
typed v1 / legacy raw private-key files, public-key trust keyfiles,
server peer pins, the identity constraints, and the `sip25519-key`
provisioning CLI (including the bounded multi-process Ristretto255
target key-ID search). It has **no sippy dependency**: the SIP
transaction/auth flow logic (challenge/retry, nonce/replay state, UA
integration) lives in the B2BUA.

## Install

**Honest status: `sip25519-km` is NOT on PyPI yet.** The coordinate
below becomes usable only after the first release (tag + published
release on the sippy/sip25519 repository). Until then, downstream
consumers (B2BUA, VoIPTests) pin the coordinate but cannot install
it, and CI verifies them against the locally-built candidate wheel
(see “Cross-repo integration before publishing”).

```sh
pip install sip25519-km==0.1.0
```

### What publishing requires (repository settings, not code)

1. A release tag **`vMAJOR.MINOR.PATCH`** exactly equal to the
   `version` in this `pyproject.toml` (e.g. `v0.1.0` for `0.1.0`).
   The release jobs fail on any other tag (KM-only tag convention;
   the only convention the pinned sippy/cimagic v3 RollReleaseDraft
   supports).
2. A **protected `pypi` environment** on the repository (GitHub →
   Settings → Environments). The publish job runs only under it.
3. A **PyPI trusted publisher** (OIDC) for that environment (PyPI →
   your project → Publishing settings → trusted publisher: owner
   `sippy`, repository `sip25519`, environment `pypi`, workflow
   `.github/workflows/python-wheels.yml`, ref the tag). The publish
   step uses `pypa/gh-action-pypi-publish` with `id-token: write` —
   **no stored PyPI token** is used or needed.

The publish job uploads ONLY the wheel/sdist artifact the test jobs
consumed from the same run (no rebuild in the publish job).

This pulls exactly `eddsa==1.0.0` (py-eddsa, the C extension with
X25519 and the Ristretto255 Schnorr primitives; PyPI 0.8.0 is not
compatible and is not used). Importing `sip25519_km` does not load
`eddsa`; only the Ristretto255 / X25519 protocol modules and the CLI
commands that need them import it lazily.

The package version (semver) is independent of the draft's two-digit
`VERSION` file.

### Platform / Python limits

- CPython **3.10-3.14** (the CI test matrix; one Ubuntu runner — a
  second Ubuntu image would duplicate, not extend, coverage).
- The package itself is pure Python (`py3-none-any`).
- `eddsa==1.0.0` (the required dependency) ships binary wheels for
  **CPython 3.10-3.14** on:
  - manylinux: x86_64, aarch64, armv7l, ppc64le, s390x, riscv64;
  - **macOS arm64 only** (Intel macOS builds from source);
  - Windows x86 (`win32`) and x64 (`win_amd64`).

  No musllinux wheels. CPython 3.8-3.9 (the dependency's
  `requires_python` is `>=3.8`) and any platform without a wheel
  build `eddsa` from its sdist and need a C toolchain (the standard
  PyPI fallback). The package's own matrix therefore stays
  3.10-3.14.

The CLI is available both as the console script `sip25519-key` and
as a module: `python -m sip25519_km.cli <command>` (the VoIPTests
scenario provisioning uses the module form with the matrix
interpreter, so it never depends on the console script being on
PATH).

The `sip25519-key` console script is provided by this package:

```
sip25519-key = sip25519_km.cli:main
```

## Library

```python
from sip25519_km import keyfile, trust, config
from sip25519_km import x25519_algs, x25519_hmac_algs, ristretto_schnorr
from sip25519_km import keygen, digest_ext, registry, transcript, hkdf, wire
```

- `keyfile` — the single load/decode path for private keys (32-octet
  X25519 secrets and canonical nonzero Ristretto255 scalars), typed
  v1 envelope plus legacy raw, atomic 0600 no-clobber writes.
- `trust` — scoped public-key trust keyfile parsing, identity rules,
  peer pins, keyid derivation.
- `config` — opt-in `[sip25519]` section plumbing (works over any
  config object exposing `has_section`/`has_option`/`get`, e.g. the
  B2BUA's MyConfigParser or a plain RawConfigParser).
- `keygen` — bounded parallel Ristretto255 target key-ID search
  (independent OS CSPRNG streams per worker, hard aggregate bound,
  clean worker termination, no output on exhaustion).
- `x25519_algs` / `x25519_hmac_algs` / `ristretto_schnorr` — the three
  protocol cores (strategy registries, public-key derivation,
  challenge/retry material; eddsa-dependent).

## Test suite, vectors, and CI

- The CI builds the wheel+sdist **once**, installs them into isolated
  venvs, and runs the suite **outside the checkout** (the test tree is
  copied out; the package resolves only from site-packages, and the
  vector test fails loudly if checkout source ever leaks in).
- Ristretto255 support is **strict**: `eddsa==1.0.0` provides it, and
  the suite must finish with **zero skips** — CI also runs the opt-in
  long tests, including the real seeded million-candidate first-match
  and same-seed replay (`SIP25519_KEYGEN_LONG=1`).
- The sdist includes the complete test tree (all helpers), is
  installed, and is tested in CI as well.
- **Draft vectors** (`vectors/*.json` at the repository root) are
  verified against the installed package in
  `km/tests/test_draft_vectors.py`:
  - X25519-HKDF-SHA256, X25519-HMAC-SHA256 and R25519-SCHNORR-SHA256
    are **supported primitives**: every fixture value (shared secret,
    K, HA1/HA2, responses, exact response transcripts, all Schnorr
    proofs, `-c` challenge transcript framing) is recomputed /
    re-verified with the package.
  - The late-offer fixtures (draft section 13) are **reference
    vectors for a proposed, not-yet-reviewed extension**: this
    package does **not** implement the late-offer protocol. The test
    only re-verifies the stored reference data with supported
    primitives (Transcript framing, the X25519 response math, Schnorr
    verification of the stored proofs, and the stored HMAC relations
    of the offer/answer proofs) and asserts the fixture's own
    not-implemented disclaimer. It claims no late-offer
    implementation.

## Cross-repo integration before publishing

Until the first release, the downstream pins (`sip25519-km==0.1.0`
in the B2BUA `requirements.txt` and in the VoIPTests SSUT image)
cannot resolve from PyPI. The pre-publish gate is the manual workflow
`.github/workflows/km-integration.yml` (Actions → “sip25519-km
cross-repo integration” → Run workflow), which:

1. builds the wheel from **this exact commit**,
2. checks out the B2BUA at `b2bua_ref` (pass the **exact commit SHA**
   for release gating) and runs its full SIP25519 test suite plus
   the X-only-startup check, installing the candidate wheel **in
   place of the pin** (documented staging — CI workspace only;
   shipped requirements keep the immutable pin; no local paths in
   product code), and
3. checks out VoIPTests at `voiptests_ref` (exact SHA) and runs
   **all three** SIP25519 scenario provisionings plus a loader
   roundtrip.

No privileged permissions or secrets are used (contents: read only),
and the publish job never consumes a candidate wheel — it re-derives
its artifact from the same run's build job. Local replay of the same
checks:

```sh
python -m build --wheel --sdist --outdir km/dist km
python -m venv /tmp/kmv && /tmp/kmv/bin/pip install km/dist/*.whl
# B2BUA: replace the unpublished pin with the candidate wheel
grep -v '^sip25519-km==' b2bua/requirements.txt > /tmp/reqs.txt
/tmp/kmv/bin/pip install -r /tmp/reqs.txt
/tmp/kmv/bin/pip install km/dist/*.whl ./b2bua
(cd b2bua && /tmp/kmv/bin/python -m unittest discover -s tests -p 'test_sip25519_*.py')
# VoIPTests provisioning (all three schemes)
for S in X25519-HKDF-SHA256 X25519-HMAC-SHA256 R25519-SCHNORR-SHA256; do
  D=$(mktemp -d)
  (cd "$D" && PYTHON_CMD=/tmp/kmv/bin/python \
    sh voiptests/scenarios/b2bua/sip25519/common.sh "$S")
done
```

Limitation: the full VoIPTests SSUT loopback tests (Docker scenario
runs) are not reproduced by the workflow; they run on the VoIPTests
CI after publication. The workflow covers exactly what the pin
change affects: provisioning and B2BUA interop.

# SIP25519 key CLI — v1

**Status: shipped.** The `sip25519-key` commands below are implemented
by this package's console script (`sip25519-key =
sip25519_km.cli:main`). The private-key file load/decode is a single
shared path (`sip25519_km.keyfile`) used by both the CLI and the
runtime (the B2BUA's `clientkey` / `serverkey` loading).

## Ownership decision: ship as a standalone package

`sip25519-key` ships as the `sip25519-km` PyPI distribution. It is an
offline provisioning tool: it does not start a B2BUA, need a running
daemon, or connect to a management socket, and it does not depend on
sippy (the B2BUA stack). This package owns the SIP25519 algorithm
registry, keyfile and pin formats, and identity rules used by the
offline side. `py-eddsa` (pinned `eddsa==1.0.0`) remains the
cryptographic dependency, with no sippy dependency or knowledge of
SIP. A generic key-generation API in `py-eddsa` could be useful to
other consumers later, but neither that API nor a second CLI is
required for this tool.

## Command interface

| Command | Behavior |
| --- | --- |
| `sip25519-key generate --type {x25519,ristretto255} --out PRIVATE` | Generate a new secret and write it in the typed v1 private-key format below. No stdout. |
| `sip25519-key generate --type ristretto255 --out PRIVATE --target-id ID8HEX --max-candidates N [--workers W]` | Bounded multi-process search for a Ristretto255 key whose 8-hex-digit key ID equals `ID8HEX` (see below). No stdout on success; exit `1` (no file) when the bound is exhausted. |
| `sip25519-key public --private PRIVATE [--type {x25519,ristretto255}]` | Print the public key as one canonical unpadded base64url line. Infer the type from the envelope; if `--type` is supplied it must match. Require `--type` for a legacy raw file. |
| `sip25519-key trust-entry --algo ALGORITHM --pubkey PUBLIC --identity IDENTITY` | Print a client trust entry: `keyid=… algo=… pubkey=… identity=…`. |
| `sip25519-key peer-pin --algo ALGORITHM --pubkey PUBLIC --peer PEER` | Print a server pin: `peer=… keyid=… algo=… pubkey=…`. |

`PUBLIC` is the base64url token printed by `public`, not a filename. The two entry commands take public input only, so operators can generate the entry on the relying host without transferring a private key. Entries are emitted one per line to stdout and must be accepted by the corresponding B2BUA loader. The key ID is lowercase hex SHA-256 of the **decoded public bytes**, not of the base64url text. Identity and peer arguments must be valid single tokens for the relevant loader; whitespace or control characters must not be able to inject fields or additional records.

X25519 generation uses 32 bytes from the OS CSPRNG and the existing X25519 public-key API. Ristretto255 generation reduces 64 bytes from the OS CSPRNG with `scalar_reduce_wide`, retrying on zero; derivation validates the scalar and uses `schnorr_public_key`. Separate files shall be generated for the two key types. An X25519 key can be used with `X25519-HKDF-SHA256` or `X25519-HMAC-SHA256`; a Ristretto255 key is for `R25519-SCHNORR-SHA256`. The entry commands accept only supported SIP25519 algorithm tokens and validate public key encoding, length, and any key-form checks applicable to that algorithm. They cannot infer how an arbitrary public key was generated; the operator must select the matching algorithm.

## Ristretto255 target key ID (`generate --target-id`)

Some deployments want to be able to *look up* a key by a short tag
(the "SIP key ID"). `generate --target-id` produces a Ristretto255
key whose key ID matches a chosen 8-hex-digit value.

- **Definition.** The key ID is EXACTLY 8 hex digits
  (case-insensitive; leading zeros allowed), defined as the first
  four RAW bytes of `SHA-256` over the **canonical raw public key**
  (the 32-octet Ristretto255 encoding). It is NOT the leading bytes
  of the public key itself and NOT of any encoded form (base64url /
  hex). `sip25519-key public` prints the public key; the ID is the
  first 8 hex characters of the SHA-256 of its decoded 32 raw octets
  (lowercase).
- **Lookup hint only.** The ID is operator metadata for finding and
  referencing a key (a 32-bit tag). It is **not** an authentication
  factor and provides no security: the protocol authenticates the
  full 32-octet public key (challenge/response binds the whole
  public key), and two different keys can share an ID
  (birthday collision in 32 bits). Trust files, pins, and the
  runtime never accept an 8-digit ID as a substitute for the public
  key.
- **Search model.** The search runs a pool of CPU processes
  (`--workers W`; default: available CPU count, honoring the process
  CPU affinity via `sched_getaffinity` when the platform provides
  it). Every worker draws candidates **independently from its own OS
  CSPRNG stream** — there is no deterministic seed, and no
  user-accessible way to make a production run reproducible.
  `--max-candidates N` is a hard **aggregate** bound: the total
  number of candidates tested across all workers never exceeds N,
  and the CLI requires it for `--target-id` (no unbounded
  chosen-ID jobs exist). Expected work for a random 32-bit ID is
  ~2^32 candidates; size N accordingly.
- **Outcome.** On success the winning key passes a winner
  re-derivation check in the parent (canonical nonzero scalar,
  public-key derivation, ID match) and is written through the normal
  atomic no-clobber `0600` keyfile path; nothing is printed. If the
  bound is exhausted, the command exits `1` with a secret-free
  message and writes **nothing** (no file, no staging). Ctrl-C (SIGINT)
  terminates all workers (bounded shutdown: 1s SIGTERM + 1s SIGKILL
  per worker, so the whole job dies within ~2*workers seconds even on
  a loaded host — a prompt-exit contract, not a wall-clock guarantee
  under extreme load), prints `interrupted`, exits `130`, and writes
  nothing. A crashing worker aborts the whole job the same
  way (exit `1`, no partial output). Usage errors (bad ID, zero/negative
  bound or worker count, `--target-id` on x25519, bound/workers without
  a target) exit `2`.
- **Reproducible testing.** The test suite drives a deterministic
  **test-only** seeded candidate sequence (`keygen.search(..., seed=)`;
  the CLI never passes a seed, so the deterministic mode is not
  reachable from the command line). One pinned seed has its first
  match at candidate ordinal 3 within a 10,000-candidate bound (the
  two-worker path and one-worker replay are covered by the fast
  tests); another pinned seed has its first match at exactly
  candidate ordinal 1,000,000, which the opt-in long test
  (`SIP25519_KEYGEN_LONG=1`) re-verifies with limited parallelism
  (proving no earlier match) and replays twice with one worker (same
  key, same ID).

## Private-key file format and compatibility

New files use a versioned, Sippy-specific PEM-style envelope. The only metadata is the key type and format version, both in the label. The exact v1 labels are `SIPPY X25519 PRIVATE KEY V1` and `SIPPY RISTRETTO255 PRIVATE KEY V1`. For example, the Ristretto255 layout is:

```text
-----BEGIN SIPPY RISTRETTO255 PRIVATE KEY V1-----
<44 characters of standard padded base64>
-----END SIPPY RISTRETTO255 PRIVATE KEY V1-----
```

The body encodes exactly 32 secret bytes using standard base64 (`+`, `/`, and one trailing `=`), not the unpadded base64url used for public output. The encoding must be canonical. Writers emit three ASCII lines with LF and a final newline; readers accept LF or CRLF, with or without a final newline. Require matching labels and reject unknown types or versions, additional fields, extra text, and multiple blocks. This is **not PKCS#8**, does not promise OpenSSL interoperability, and does **not encrypt** the key. SIP algorithm names, identities, realms, and peers are not stored in the envelope; public keys and key IDs are derived rather than stored.

Keep existing 32-byte raw files readable without migration. The CLI requires `--type` when reading raw bytes; the runtime takes the expected key type from the configured SIP algorithm(s). For an armored file, both the CLI and runtime reject a type mismatch, and a file beginning with `-----BEGIN ` is never retried as raw if envelope parsing fails. The raw format has no type metadata, so a legacy file cannot provide this mismatch check. `generate` writes only the typed format in v1. The CLI and runtime loader support must ship together so generated files are usable as `clientkey` or `serverkey`.

## File handling and failure behavior

- Generate with mode `0600` or stricter from the first write. Publish the destination only after writing the complete key (unique private staging file in the same operator-controlled directory, published by an atomic no-clobber hard link — `link(2)` needs the same filesystem, which always holds since staging sits in the destination's own directory); never overwrite an existing path or follow a destination symlink, and a racing path published before ours always wins and is preserved. Clean up the private staging file on failure. Use an operator-controlled directory.
- Read only regular private files with the same permission and format requirements as the runtime loader. Check the opened file, not just the path. No private input via argv or stdin; no private output via stdout, logs, or diagnostics.
- Public-output commands print exactly one newline-terminated line on success. Exit `0` on success, `2` for usage errors, and `1` for validation or I/O failures. Errors go to stderr without including key material; failures must not emit a usable-looking partial record.
- Do not edit trust files, pin files, or configuration in place. Do not revoke keys or reload the daemon. Operators stage and review the generated lines, then use the existing dual-key/dual-pin rotation and reload procedure.

## Example: stage a new R25519 server key and pin

On the server, in a private directory:

```sh
sip25519-key generate --type ristretto255 --out server-next.key
sip25519-key public --private server-next.key
```

Transfer only the printed public value to the peer operator through an authenticated channel. On the peer, with that value in `SERVER_PUBLIC`:

```sh
sip25519-key peer-pin --algo R25519-SCHNORR-SHA256 \
  --pubkey "$SERVER_PUBLIC" --peer example.net
```

Review and add the new pin alongside the old one before switching `serverkey`; follow the B2BUA's rotation order. For a client rotation, use `trust-entry` with the existing client identity instead.

To generate a R25519 key with a chosen 8-hex-digit lookup ID (see
[Ristretto255 target key ID](#ristretto255-target-key-id-generate---target-id)):

```sh
sip25519-key generate --type ristretto255 --out next.key \
  --target-id 8f531590 --max-candidates 5000000000 --workers 8
sip25519-key public --private next.key   # whose SHA-256 starts 8f531590
```

If the bound is exhausted the command exits `1` and writes nothing;
run it again (the search is stateless) or raise the bound.

## Acceptance checks for implementation

- Both generated secret types load in the runtime and derive the same public bytes as its corresponding algorithm API. Generation keeps the private file owner-only even under a permissive umask.
- Legacy raw files still load in the runtime. The CLI requires an explicit type for raw input, infers the type for armored input, and rejects a conflicting explicit type. The runtime rejects an armored key of the wrong type for either `clientkey` or `serverkey`.
- Malformed envelopes (including unknown versions, mismatched labels, extra blocks, and noncanonical base64) are rejected without falling back to raw decoding.
- Trust and pin output round-trip through the actual loaders, with canonical unpadded base64url and matching key IDs. Distinct keys can coexist for the same identity or peer during rotation.
- Existing destinations, symlink destinations, insecure private inputs, wrong lengths, zero/noncanonical Ristretto scalars, invalid public values, unsupported algorithms, and malformed tokens fail cleanly. No test or command prints private bytes.
