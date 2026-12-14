#
# sip25519_km — offline SIP25519 key management
# for draft-sip-digest-auth-x25519-ristretto255-schnorr.
#
# Standalone (no sippy dependency): typed v1 / legacy raw private-key
# file codec and loader, scoped public-key trust keyfiles, server peer
# pins, the sip25519-key provisioning CLI (generate / public /
# trust-entry / peer-pin), and the bounded multi-process Ristretto255
# target key-ID search.
#
# Modules:
#   - transcript.py       : byte-exact Transcript framing per draft §5
#   - hkdf.py             : HKDF-SHA256 (RFC 5869), stdlib-only
#   - digest_ext.py       : strict extension-parameter
#                           parsing/validation (server-pubkey,
#                           client-pubkey, client-challenge,
#                           server-response), pre-challenge shape
#                           detection
#   - registry.py         : independent auth-strategy registry
#   - trust.py            : scoped public-key trust / identity lookup,
#                           peer pins, keyfile format, private-
#                           credential references
#   - keyfile.py          : shared typed v1 / legacy raw private-key
#                           file codec (atomic 0600 no-clobber writes)
#   - keygen.py           : bounded parallel Ristretto255 target
#                           key-ID search
#   - config.py           : opt-in [sip25519] configuration plumbing
#                           (works over any config object exposing
#                           has_section/has_option/get)
#   - wire.py             : wire framing extraction
#   - x25519_algs.py / x25519_hmac_algs.py / ristretto_schnorr.py :
#                           the three protocol cores (eddsa-dependent
#                           modules are imported lazily)
#   - cli.py              : sip25519-key command-line entry point
#
# Importing this package does not load eddsa; the Ristretto255 /
# X25519 protocol modules (and the CLI commands that need them) import
# it lazily.
#
# SIP transaction and auth flow logic (challenge/retry, nonce/replay
# state, UA integration) intentionally lives in the B2BUA, not here.
#
# The draft (draft-sip-digest-auth-X25519-Ristretto255-Schnorr) in the
# surrounding repository is authoritative.  Illustrative example
# values in the draft's section 13 are syntactic only and MUST NOT be
# used as crypto vectors.
