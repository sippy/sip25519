#
# Authenticated offerless INVITE (late offer) -- shared proof core.
#
# draft-sip-digest-auth-x25519-ristretto255-schnorr section 13 (revision 02
# late-offer design, digest-parameter form):
#
#   * The UAC sends an OFFERLESS INVITE (no body, Content-Length: 0) with
#     qop=auth-int, so the exactly-empty body is integrity-bound by the
#     authenticated INVITE's body-hash.  The extension is in effect for a
#     dialog when that INVITE was authenticated with one of the three
#     sip25519 algorithms.  There is no option tag and no new challenge.
#   * The UAS 2xx carries the actual SDP late offer and an
#     Authentication-Info that echoes the accepted INVITE credentials
#     UNMODIFIED and adds  offer-proof="<b64url>": a server proof over the
#     exact offer octets plus the accepted INVITE context and the dialog
#     identifiers.  The UAC verifies the offer-proof BEFORE applying the
#     SDP.
#   * The dialog ACK carries the SDP answer and an Authorization that
#     preserves the INVITE credentials UNMODIFIED (the same nc and the SAME
#     cnonce are reused -- no new challenge, no new client nonce) and adds
#     answer-proof="<b64url>": a client proof committing to the verified
#     offer proof, the exact offer, and the exact answer.
#
# This module is the STANDALONE shared implementation of the proof
# generation and verification for ALL THREE schemes (X25519-HKDF-SHA256,
# X25519-HMAC-SHA256, R25519-SCHNORR-SHA256) plus the pure wire helpers
# (Digest parameter parse/copy/serialize) used by the SIP runtimes.  It has
# no sippy dependency: headers are passed as wire strings or as objects
# exposing the same attribute surface (otherparams list of (name, value)).
#
# Transcripts use the draft section 5 framing (transcript.Transcript) and
# bind: an explicit protocol version/context, an explicit role, the
# algorithm, the full accepted-INVITE credential set (realm, username,
# nonce, nc, cnonce, qop, response, uri, body-hash), the dialog identifiers
# (Call-ID, From tag, 2xx To tag, numeric CSeq, the 2xx Contact), both
# public keys, and the exact offer / answer bytes (SHA-256).  A proof for
# another role, dialog, fork, or INVITE context cannot verify.
#
# Failure statuses are distinct: 'missing' (the proof / Authentication-Info
# is absent) versus 'invalid' (present but does not verify / malformed).
# Callers decide policy: the required (no silent fallback) policy fails
# closed on BOTH -- ACK the 2xx, reject the media, then BYE; a UAS NEVER
# challenges or responds to the ACK.
#

import hashlib
import hmac
import re

from sip25519_km.digest_ext import (
    DigestExtError, b64url_decode_canonical, b64url_encode_canonical)
from sip25519_km.hkdf import hkdf
from sip25519_km.transcript import Transcript

# ---------------------------------------------------------------------------
# Protocol constants (explicit domain separation; all fixed, no aliases)
# ---------------------------------------------------------------------------
PROTOCOL_VERSION = 'SIP25519-LateOffer-v1'
ROLE_SERVER_OFFER = 'server-offer'
ROLE_CLIENT_ANSWER = 'client-answer'

T_SRV_LABEL = 'SIP25519-LateOffer-ServerProof-v1'
T_CLI_LABEL = 'SIP25519-LateOffer-ClientProof-v1'

# Role-separated HKDF labels per X25519 scheme (the info transcripts also
# carry the algorithm, so keys never cross schemes or roles).
SALT_LABELS = {
    'X25519-HKDF-SHA256': 'SIP-Digest-X25519-HKDF-SHA256-late-offer-salt-v1',
    'X25519-HMAC-SHA256': 'SIP-Digest-X25519-HMAC-SHA256-late-offer-salt-v1',
}
SERVER_INFO_LABELS = {
    'X25519-HKDF-SHA256': 'SIP-Digest-X25519-HKDF-SHA256-late-offer-server-v1',
    'X25519-HMAC-SHA256': 'SIP-Digest-X25519-HMAC-SHA256-late-offer-server-v1',
}
CLIENT_INFO_LABELS = {
    'X25519-HKDF-SHA256': 'SIP-Digest-X25519-HKDF-SHA256-late-offer-client-v1',
    'X25519-HMAC-SHA256': 'SIP-Digest-X25519-HMAC-SHA256-late-offer-client-v1',
}
# R25519 challenge labels (independent per role; draft 9.4 style).
SCHNORR_SRV_C_LABEL = 'SIP-Digest-R25519-SCHNORR-SHA256-LateOfferServer-c-v1'
SCHNORR_CLI_C_LABEL = 'SIP-Digest-R25519-SCHNORR-SHA256-LateOfferClient-c-v1'

ALGOS = ('X25519-HKDF-SHA256', 'X25519-HMAC-SHA256', 'R25519-SCHNORR-SHA256')
X25519_ALGOS = ('X25519-HKDF-SHA256', 'X25519-HMAC-SHA256')

# Digest extension parameters carried by the extension (draft 4 / 13).
OFFER_PROOF_PARAM = 'offer-proof'
ANSWER_PROOF_PARAM = 'answer-proof'
LATE_OFFER_PARAMS = (OFFER_PROOF_PARAM, ANSWER_PROOF_PARAM)

# Proof sizes: 32 octets (HMAC-SHA256 MAC) for the X25519 schemes, 64
# octets (R || s) for R25519-SCHNORR-SHA256.
PROOF_LEN = {'X25519-HKDF-SHA256': 32, 'X25519-HMAC-SHA256': 32,
             'R25519-SCHNORR-SHA256': 64}

# Verification / eligibility statuses.
VALID = 'valid'
MISSING = 'missing'
INVALID = 'invalid'

# The accepted-INVITE credential set that the ACK Authorization must carry
# UNMODIFIED (draft 13.6).  Compared byte-exact.
CREDENTIAL_PARAMS = ('realm', 'username', 'nonce', 'nc', 'cnonce', 'qop',
                     'uri', 'response')
# Extension parameters that are part of the credential binding (the UAS
# authenticated them with the INVITE).
EXT_CREDENTIAL_PARAMS = ('algorithm', 'client-pubkey')


class LateOfferError(Exception):
    """Protocol error (secret-safe message; no proof/key material)."""


# ---------------------------------------------------------------------------
# Context
# ---------------------------------------------------------------------------
class InviteContext(object):
    """The accepted-INVITE context that anchors both late-offer proofs.

    All fields are the EXACT transmitted values (wire strings, unescaped
    for quoted Digest parameters): the INVITE Authorization credential set
    plus the dialog identifiers of the authenticated INVITE and the 2xx.
    """

    _fields = ('algorithm', 'realm', 'username', 'nonce', 'nc', 'cnonce',
               'qop', 'uri', 'response', 'client_pubkey', 'server_pubkey',
               'call_id', 'from_tag', 'to_tag', 'cseq', 'contact')

    def __init__(self, algorithm, realm, username, nonce, nc, cnonce, qop,
                 uri, response, client_pubkey, server_pubkey, call_id,
                 from_tag, to_tag, cseq, contact):
        self.algorithm = algorithm
        self.realm = realm
        self.username = username if (isinstance(username, str) and username) else ''
        self.nonce = nonce
        self.nc = nc
        self.cnonce = cnonce
        self.qop = qop
        self.uri = uri
        self.response = response
        self.client_pubkey = bytes(client_pubkey)
        self.server_pubkey = bytes(server_pubkey)
        self.call_id = call_id
        self.from_tag = from_tag
        self.to_tag = to_tag
        self.cseq = cseq
        self.contact = contact
        self._validate()

    def _validate(self):
        if self.algorithm not in ALGOS:
            raise LateOfferError('unsupported algorithm %r' % (self.algorithm,))
        for name in ('realm', 'nonce', 'nc', 'cnonce', 'uri', 'response',
                     'call_id', 'from_tag', 'to_tag', 'cseq', 'contact'):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise LateOfferError('context field %r must be a non-empty '
                                     'string' % name)
        # Eligibility (draft 13.2): the anchor INVITE MUST have been
        # authenticated with qop=auth-int (the exactly-empty body is then
        # integrity-bound by the body-hash).  An auth-only INVITE does not
        # bind its (empty) body and is NOT eligible.
        if self.qop != 'auth-int':
            raise LateOfferError(
                'late offer requires the anchor INVITE to use qop=auth-int '
                '(got %r); an exactly-empty body is eligible only under '
                'auth-int' % (self.qop,))
        if not re.match(r'^[0-9a-fA-F]{8}$', self.nc):
            raise LateOfferError('context nc must be eight hex digits')
        if not re.match(r'^[0-9]+$', self.cseq):
            raise LateOfferError('context cseq must be the numeric CSeq '
                                 'string as transmitted')
        if len(self.client_pubkey) != 32 or len(self.server_pubkey) != 32:
            raise LateOfferError('public keys must be 32 octets')

    def fingerprint(self):
        """Deterministic digest of the full anchor context (for state
        binding and retransmission identity)."""
        h = hashlib.sha256()
        for name in self._fields:
            value = getattr(self, name)
            if isinstance(value, bytes):
                h.update(value)
            else:
                h.update(value.encode('utf-8'))
            h.update(b'\x00')
        return h.digest()


def body_hash_empty():
    """The body-hash transcript field for an exactly-empty entity body
    under qop=auth-int: the raw 32-octet SHA-256 of the zero-length body."""
    return hashlib.sha256(b'').digest()


# ---------------------------------------------------------------------------
# Transcripts (draft 13.4)
# ---------------------------------------------------------------------------
def server_proof_transcript(ctx, offer_octets):
    """T_srv: binds the exact 2xx offer octets, the accepted INVITE
    proof/context, and the dialog identifiers (2xx To tag and Contact)."""
    if not isinstance(offer_octets, (bytes, bytearray)):
        raise LateOfferError('offer_octets must be the exact entity bytes')
    offer_octets = bytes(offer_octets)
    fields = [
        ('protocol-version', PROTOCOL_VERSION.encode('ascii')),
        ('role', ROLE_SERVER_OFFER.encode('ascii')),
        ('algorithm', ctx.algorithm.encode('utf-8')),
        ('realm', ctx.realm.encode('utf-8')),
        ('username', ctx.username.encode('utf-8')),
        ('call-id', ctx.call_id.encode('utf-8')),
        ('from-tag', ctx.from_tag.encode('utf-8')),
        ('to-tag', ctx.to_tag.encode('utf-8')),
        ('cseq', ctx.cseq.encode('ascii')),
        ('contact', ctx.contact.encode('utf-8')),
        ('uri', ctx.uri.encode('utf-8')),
        ('qop', ctx.qop.encode('ascii')),
        ('body-hash', body_hash_empty()),
        ('nonce', ctx.nonce.encode('utf-8')),
        ('nc', ctx.nc.encode('ascii')),
        ('cnonce', ctx.cnonce.encode('utf-8')),
        ('response', ctx.response.encode('utf-8')),
        ('server-pubkey', ctx.server_pubkey),
        ('client-pubkey', ctx.client_pubkey),
        ('offer-hash', hashlib.sha256(offer_octets).digest()),
    ]
    return Transcript(T_SRV_LABEL, fields).to_bytes()


def client_proof_transcript(ctx, offer_octets, offer_proof_octets,
                            answer_octets):
    """T_cli: same context as T_srv plus the verified server proof (the
    exact offer-proof octets as transmitted) and the exact answer octets."""
    if not isinstance(offer_octets, (bytes, bytearray)) \
            or not isinstance(answer_octets, (bytes, bytearray)):
        raise LateOfferError('offer/answer octets must be the exact bytes')
    if not isinstance(offer_proof_octets, (bytes, bytearray)):
        raise LateOfferError('offer_proof_octets must be the raw proof octets')
    fields = [
        ('protocol-version', PROTOCOL_VERSION.encode('ascii')),
        ('role', ROLE_CLIENT_ANSWER.encode('ascii')),
        ('algorithm', ctx.algorithm.encode('utf-8')),
        ('realm', ctx.realm.encode('utf-8')),
        ('username', ctx.username.encode('utf-8')),
        ('call-id', ctx.call_id.encode('utf-8')),
        ('from-tag', ctx.from_tag.encode('utf-8')),
        ('to-tag', ctx.to_tag.encode('utf-8')),
        ('cseq', ctx.cseq.encode('ascii')),
        ('contact', ctx.contact.encode('utf-8')),
        ('uri', ctx.uri.encode('utf-8')),
        ('qop', ctx.qop.encode('ascii')),
        ('body-hash', body_hash_empty()),
        ('nonce', ctx.nonce.encode('utf-8')),
        ('nc', ctx.nc.encode('ascii')),
        ('cnonce', ctx.cnonce.encode('utf-8')),
        ('response', ctx.response.encode('utf-8')),
        ('server-pubkey', ctx.server_pubkey),
        ('client-pubkey', ctx.client_pubkey),
        ('offer-hash', hashlib.sha256(bytes(offer_octets)).digest()),
        ('offer-proof', bytes(offer_proof_octets)),
        ('answer-hash', hashlib.sha256(bytes(answer_octets)).digest()),
    ]
    return Transcript(T_CLI_LABEL, fields).to_bytes()


# ---------------------------------------------------------------------------
# X25519 schemes: role-separated keys + HMAC-SHA256 proofs (draft 13.5)
# ---------------------------------------------------------------------------
def _x25519_role_keys(algorithm, z, ctx):
    """K_srv / K_cli derived from the X25519 shared secret Z of the
    accepted INVITE, anchored to the INVITE nonce/nc/cnonce and
    role-separated by domain labels."""
    if algorithm not in X25519_ALGOS:
        raise LateOfferError('role keys are defined for the X25519 schemes')
    if not isinstance(z, (bytes, bytearray)) or len(z) != 32:
        raise LateOfferError('shared secret must be 32 octets')
    if bytes(z) == b'\x00' * 32:
        raise LateOfferError('all-zero X25519 shared secret is rejected')
    z = bytes(z)
    salt = Transcript(SALT_LABELS[algorithm], [
        ('nonce', ctx.nonce.encode('utf-8')),
        ('nc', ctx.nc.encode('ascii')),
        ('cnonce', ctx.cnonce.encode('utf-8'))]).to_bytes()

    def info(label):
        return Transcript(label, [
            ('algorithm', ctx.algorithm.encode('utf-8')),
            ('username', ctx.username.encode('utf-8')),
            ('realm', ctx.realm.encode('utf-8')),
            ('server-pubkey', ctx.server_pubkey),
            ('client-pubkey', ctx.client_pubkey)]).to_bytes()
    k_srv = hkdf(z, salt, info(SERVER_INFO_LABELS[algorithm]), 32)
    k_cli = hkdf(z, salt, info(CLIENT_INFO_LABELS[algorithm]), 32)
    return (k_srv, k_cli)


def compute_offer_proof_x25519(algorithm, ctx, offer_octets, z):
    """offer-proof = HMAC-SHA256(K_srv, T_srv) -> wire b64url string."""
    k_srv, _ = _x25519_role_keys(algorithm, z, ctx)
    t = server_proof_transcript(ctx, offer_octets)
    return b64url_encode_canonical(
        hmac.new(k_srv, t, hashlib.sha256).digest())


def verify_offer_proof_x25519(algorithm, ctx, offer_octets, proof_wire, z):
    """Client-side verification of offer-proof in the 2xx.

    Returns (VALID|MISSING|INVALID, reason).  'missing' when proof_wire is
    None/empty; every malformed or non-verifying value is 'invalid' with a
    secret-safe reason.  Constant-time comparison for the MAC."""
    if proof_wire is None or proof_wire == '':
        return (MISSING, 'offer-proof absent')
    try:
        raw = b64url_decode_canonical(proof_wire)
        if len(raw) != PROOF_LEN[algorithm]:
            return (INVALID, 'offer-proof length')
        k_srv, _ = _x25519_role_keys(algorithm, z, ctx)
        t = server_proof_transcript(ctx, offer_octets)
        expected = hmac.new(k_srv, t, hashlib.sha256).digest()
        if not hmac.compare_digest(raw, expected):
            return (INVALID, 'offer-proof verification failed')
    except (DigestExtError, LateOfferError) as e:
        return (INVALID, str(e))
    return (VALID, None)


def compute_answer_proof_x25519(algorithm, ctx, offer_octets,
                                offer_proof_wire, answer_octets, z):
    """answer-proof = HMAC-SHA256(K_cli, T_cli) -> wire b64url string.

    Commits to the VERIFIED server proof: offer_proof_wire is the exact
    offer-proof value the client received and verified (its raw octets are
    bound into T_cli)."""
    _, k_cli = _x25519_role_keys(algorithm, z, ctx)
    proof_octets = b64url_decode_canonical(offer_proof_wire)
    t = client_proof_transcript(ctx, offer_octets, proof_octets, answer_octets)
    return b64url_encode_canonical(
        hmac.new(k_cli, t, hashlib.sha256).digest())


def verify_answer_proof_x25519(algorithm, ctx, offer_octets,
                               sent_offer_proof_wire, answer_octets,
                               proof_wire, z):
    """Server-side verification of answer-proof in the dialog ACK.

    sent_offer_proof_wire: the exact offer-proof value the UAS transmitted
    in the 2xx (the UAS binds its OWN proof, not a client-supplied one).
    Returns (VALID|MISSING|INVALID, reason)."""
    if proof_wire is None or proof_wire == '':
        return (MISSING, 'answer-proof absent')
    try:
        raw = b64url_decode_canonical(proof_wire)
        if len(raw) != PROOF_LEN[algorithm]:
            return (INVALID, 'answer-proof length')
        _, k_cli = _x25519_role_keys(algorithm, z, ctx)
        offer_proof_octets = b64url_decode_canonical(sent_offer_proof_wire)
        t = client_proof_transcript(ctx, offer_octets, offer_proof_octets,
                                    answer_octets)
        expected = hmac.new(k_cli, t, hashlib.sha256).digest()
        if not hmac.compare_digest(raw, expected):
            return (INVALID, 'answer-proof verification failed')
    except (DigestExtError, LateOfferError) as e:
        return (INVALID, str(e))
    return (VALID, None)


# ---------------------------------------------------------------------------
# R25519-SCHNORR-SHA256: fresh role-separated Schnorr proofs (draft 13.5)
# ---------------------------------------------------------------------------
def _r25519_schnorr_core():
    # Lazy import: eddsa is a heavy C dependency; only the R25519 path
    # needs it (same policy as the rest of the package).
    from sip25519_km import ristretto_schnorr
    return ristretto_schnorr


def compute_offer_proof_r25519(ctx, offer_octets, server_secret):
    """offer-proof = fresh Schnorr proof (R_s || s_s) over T_srv under the
    server key, with the independent server challenge label.  Returns the
    wire b64url string.  Raising is an operator error (wrong key type);
    runtimes treat it as a fail-closed configuration failure."""
    if ctx.algorithm != 'R25519-SCHNORR-SHA256':
        raise LateOfferError('r25519 proofs are R25519-SCHNORR-SHA256-only')
    core = _r25519_schnorr_core()
    from functools import partial
    t = server_proof_transcript(ctx, offer_octets)

    def encode_challenge(commitment):
        return Transcript(SCHNORR_SRV_C_LABEL, [
            ('T_srv', t), ('R_s', commitment)]).to_bytes()
    return core._prove(bytes(server_secret),
                       partial(encode_challenge))


def verify_offer_proof_r25519(ctx, offer_octets, proof_wire):
    """Client-side verification.  Returns (VALID|MISSING|INVALID, reason)."""
    if proof_wire is None or proof_wire == '':
        return (MISSING, 'offer-proof absent')
    try:
        core = _r25519_schnorr_core()
        from functools import partial
        raw = core.decode_b64url(proof_wire, 64, OFFER_PROOF_PARAM)
        spk = core._validate_point(ctx.server_pubkey, 'server-pubkey')
        t = server_proof_transcript(ctx, offer_octets)

        def encode_challenge(commitment):
            return Transcript(SCHNORR_SRV_C_LABEL, [
                ('T_srv', t), ('R_s', commitment)]).to_bytes()
        if not core.schnorr_verify(spk, raw, partial(encode_challenge)):
            return (INVALID, 'offer-proof verification failed')
    except Exception as e:
        return (INVALID, str(e))
    return (VALID, None)


def compute_answer_proof_r25519(ctx, offer_octets, offer_proof_wire,
                                answer_octets, client_secret):
    """answer-proof = fresh Schnorr proof (R_c || s_c) over T_cli under the
    client key, committing to the verified offer proof."""
    if ctx.algorithm != 'R25519-SCHNORR-SHA256':
        raise LateOfferError('r25519 proofs are R25519-SCHNORR-SHA256-only')
    core = _r25519_schnorr_core()
    from functools import partial
    proof_octets = b64url_decode_canonical(offer_proof_wire)
    t = client_proof_transcript(ctx, offer_octets, proof_octets, answer_octets)

    def encode_challenge(commitment):
        return Transcript(SCHNORR_CLI_C_LABEL, [
            ('T_cli', t), ('R_c', commitment)]).to_bytes()
    return core._prove(bytes(client_secret),
                       partial(encode_challenge))


def verify_answer_proof_r25519(ctx, offer_octets, sent_offer_proof_wire,
                               answer_octets, proof_wire):
    """Server-side verification.  Returns (VALID|MISSING|INVALID, reason)."""
    if proof_wire is None or proof_wire == '':
        return (MISSING, 'answer-proof absent')
    try:
        core = _r25519_schnorr_core()
        from functools import partial
        raw = core.decode_b64url(proof_wire, 64, ANSWER_PROOF_PARAM)
        cpk = core._validate_point(ctx.client_pubkey, 'client-pubkey')
        offer_proof_octets = b64url_decode_canonical(sent_offer_proof_wire)
        t = client_proof_transcript(ctx, offer_octets, offer_proof_octets,
                                    answer_octets)

        def encode_challenge(commitment):
            return Transcript(SCHNORR_CLI_C_LABEL, [
                ('T_cli', t), ('R_c', commitment)]).to_bytes()
        if not core.schnorr_verify(cpk, raw, partial(encode_challenge)):
            return (INVALID, 'answer-proof verification failed')
    except Exception as e:
        return (INVALID, str(e))
    return (VALID, None)


# ---------------------------------------------------------------------------
# Scheme-agnostic entry points (all three schemes, one call shape)
# ---------------------------------------------------------------------------
def compute_offer_proof(ctx, offer_octets, key_material):
    """X25519 schemes: key_material is the X25519 shared secret Z.
    R25519: the server private scalar.  Returns the wire b64url proof."""
    if ctx.algorithm in X25519_ALGOS:
        return compute_offer_proof_x25519(ctx.algorithm, ctx, offer_octets,
                                          key_material)
    return compute_offer_proof_r25519(ctx, offer_octets, key_material)


def verify_offer_proof(ctx, offer_octets, proof_wire, key_material):
    """X25519 schemes: key_material is Z; R25519: key_material is ignored
    (verification uses the pinned server public key in the context).
    Returns (VALID|MISSING|INVALID, reason)."""
    if ctx.algorithm in X25519_ALGOS:
        return verify_offer_proof_x25519(ctx.algorithm, ctx, offer_octets,
                                         proof_wire, key_material)
    return verify_offer_proof_r25519(ctx, offer_octets, proof_wire)


def compute_answer_proof(ctx, offer_octets, offer_proof_wire,
                         answer_octets, key_material):
    if ctx.algorithm in X25519_ALGOS:
        return compute_answer_proof_x25519(ctx.algorithm, ctx, offer_octets,
                                           offer_proof_wire, answer_octets,
                                           key_material)
    return compute_answer_proof_r25519(ctx, offer_octets, offer_proof_wire,
                                       answer_octets, key_material)


def verify_answer_proof(ctx, offer_octets, sent_offer_proof_wire,
                        answer_octets, proof_wire, key_material=None):
    if ctx.algorithm in X25519_ALGOS:
        return verify_answer_proof_x25519(ctx.algorithm, ctx, offer_octets,
                                          sent_offer_proof_wire,
                                          answer_octets, proof_wire,
                                          key_material)
    return verify_answer_proof_r25519(ctx, offer_octets,
                                      sent_offer_proof_wire, answer_octets,
                                      proof_wire)


# ---------------------------------------------------------------------------
# Pure wire helpers: Digest parameter parse / copy / serialize.
#
# Used by the SIP runtimes to (a) emit the 2xx Authentication-Info
# (the accepted INVITE credentials UNMODIFIED + offer-proof) and (b) check
# that the dialog ACK Authorization preserves the INVITE credentials
# unmodified plus answer-proof (no stale, no duplicate, no drift).
# ---------------------------------------------------------------------------
_AUTH_SCHEME_RE = re.compile(r'^\s*Digest\s+', re.IGNORECASE)

# Parameters that are always quoted in the wire forms this extension
# produces; the parser accepts quoted or bare values for all of them.
_KNOWN_PARAMS = set(CREDENTIAL_PARAMS) | set(EXT_CREDENTIAL_PARAMS) | \
    set(LATE_OFFER_PARAMS)


def parse_digest_params(value):
    """Parse the value part of a Digest Authorization / Authentication-Info
    header into an ordered list of (name, raw_value) pairs.

    Strict and total for the shapes this extension handles:
      * value must start with the 'Digest' scheme (case-insensitive);
      * parameters are comma-separated name=value pairs; names are
        compared case-insensitively and returned lowercased;
      * a quoted value is unescaped (\" and \\ per RFC 3261 2.3);
      * duplicate parameter names (case-insensitive) are rejected
        (ambiguous; the extension never accepts a duplicate proof);
      * unknown/empty parameter names or values are rejected.
    Returns a list (wire order preserved).  Raises LateOfferError.
    """
    if not isinstance(value, str) or not value:
        raise LateOfferError('Digest header value must be a non-empty string')
    rest = value
    m = _AUTH_SCHEME_RE.match(rest)
    if not m:
        raise LateOfferError('Digest header value must start with "Digest"')
    rest = rest[m.end():]
    if rest.strip() == '':
        raise LateOfferError('Digest header has no parameters')
    out = []
    seen = set()
    for raw in rest.split(','):
        item = raw.strip()
        if item == '':
            raise LateOfferError('empty Digest parameter')
        if '=' not in item:
            raise LateOfferError('Digest parameter without "=": %r' % item[:20])
        name, val = item.split('=', 1)
        name = name.strip().lower()
        if not name or any(not (c.isalnum() or c in '-._') for c in name):
            raise LateOfferError('invalid Digest parameter name')
        if name in seen:
            raise LateOfferError('duplicate Digest parameter: %s' % name)
        seen.add(name)
        val = val.strip()
        if val.startswith('"'):
            if len(val) < 2 or not val.endswith('"'):
                raise LateOfferError('unterminated quoted Digest value: %s'
                                     % name)
            inner = val[1:-1]
            if inner == '':
                val_out = ''
            else:
                if '\\"' not in inner and '\\\\' not in inner:
                    if '"' in inner or '\\' in inner:
                        raise LateOfferError(
                            'unescaped quote in Digest value: %s' % name)
                    val_out = inner
                else:
                    out_chars = []
                    i = 0
                    while i < len(inner):
                        c = inner[i]
                        if c == '\\' and i + 1 < len(inner) \
                                and inner[i + 1] in ('"', '\\'):
                            out_chars.append(inner[i + 1])
                            i += 2
                            continue
                        out_chars.append(c)
                        i += 1
                    val_out = ''.join(out_chars)
        else:
            if val == '':
                raise LateOfferError('empty Digest value: %s' % name)
            if any(c.isspace() for c in val):
                raise LateOfferError('whitespace in unquoted Digest value: %s'
                                     % name)
            val_out = val
        out.append((name, val_out))
    return out


def params_to_dict(pairs):
    """Ordered list of (name, value) -> dict (case-insensitive names;
    duplicates are already impossible from parse_digest_params)."""
    return {n: v for (n, v) in pairs}


def extract_proof_param(pairs, param):
    """Return the (unescaped) wire value of a late-offer proof parameter,
    or None when absent.  param must be one of LATE_OFFER_PARAMS."""
    if param not in LATE_OFFER_PARAMS:
        raise LateOfferError('unknown proof parameter %r' % (param,))
    for (n, v) in pairs:
        if n == param:
            return v
    return None


def decode_proof_value(value, param, algorithm):
    """Strict decode of a proof parameter value for an algorithm:
    canonical unpadded base64url of exactly PROOF_LEN[algorithm] octets.
    Returns the raw octets.  Raises LateOfferError / DigestExtError."""
    if not isinstance(value, str) or not value:
        raise LateOfferError('%s value must be a non-empty string' % param)
    raw = b64url_decode_canonical(value)
    if len(raw) != PROOF_LEN[algorithm]:
        raise LateOfferError('%s must decode to exactly %d octets for %s'
                             % (param, PROOF_LEN[algorithm], algorithm))
    return raw


def append_proof_param(auth_value, param, proof_b64):
    """Return a new Digest header value: the input value's parameters
    UNMODIFIED plus `param="<proof_b64>"` appended.

    Strict:
      * the input must be a valid Digest value (parsed here);
      * the proof parameter must NOT already be present (a duplicate
        proof is ambiguous and must never be emitted or accepted);
      * proof_b64 must be canonical unpadded base64url (re-checked, not
        trusted from the caller).
    Used to build both the 2xx Authentication-Info (offer-proof) and the
    dialog ACK Authorization (answer-proof) from the accepted INVITE
    Authorization."""
    if param not in LATE_OFFER_PARAMS:
        raise LateOfferError('unknown proof parameter %r' % (param,))
    b64url_decode_canonical(proof_b64)   # canonical check (raises)
    pairs = parse_digest_params(auth_value)
    for (n, _v) in pairs:
        if n == param:
            raise LateOfferError('duplicate proof parameter %s' % param)
    joined = ','.join('%s=%s' % (n, _fmt_param_value(n, v))
                      for (n, v) in pairs)
    return 'Digest %s,%s="%s"' % (joined, param, proof_b64)


def _fmt_param_value(name, value):
    """Re-serialize a parameter value: quote the string-carrying
    parameters (realm/username/nonce/cnonce/response/uri and the
    extension parameters); leave nc/qop/algorithm bare (as the wire
    forms in this draft emit them).  Values are escaped (\" and \\)."""
    if name in ('nc', 'qop', 'algorithm'):
        if value == '' or any(c.isspace() or c == '"' or c == '\\'
                              for c in value):
            raise LateOfferError('unsafe bare value for %s' % name)
        return value
    escaped = value.replace('\\', '\\\\').replace('"', '\\"')
    return '"%s"' % escaped


def credentials_match(invite_auth_value, ack_auth_value):
    """Check that the dialog ACK Authorization preserves the accepted
    INVITE credentials UNMODIFIED and carries answer-proof (and no
    offer-proof).

    Both arguments are full Digest header values (the INVITE's
    Authorization as transmitted, and the ACK's Authorization as
    received).  Returns (ok, reason): ok is True only when
      * every credential parameter (realm, username, nonce, nc, cnonce,
        qop, uri, response, algorithm, client-pubkey) is present in BOTH
        and byte-identical;
      * the ACK carries exactly one answer-proof;
      * neither side carries offer-proof (offer-proof only belongs in
        the 2xx Authentication-Info);
      * no other unexpected parameters are present in the ACK.
    A STALE (different nc/cnonce/response/...) credential set, a missing
    credential, or a duplicate parameter all fail closed.
    """
    try:
        inv = params_to_dict(parse_digest_params(invite_auth_value))
        ack = params_to_dict(parse_digest_params(ack_auth_value))
    except LateOfferError as e:
        return (False, 'parse: %s' % e)
    for param in CREDENTIAL_PARAMS + EXT_CREDENTIAL_PARAMS:
        if param == 'username':
            # Absent username on the INVITE == absent on the ACK (zero-
            # length identity); present on one side only is a drift.
            if ('username' in inv) != ('username' in ack):
                return (False, 'username presence mismatch')
            if 'username' in inv and inv['username'] != ack['username']:
                return (False, 'username mismatch')
            continue
        if param not in inv:
            return (False, 'credential %s absent from the accepted INVITE'
                    % param)
        if param not in ack:
            return (False, 'credential %s absent from the ACK' % param)
        if inv[param] != ack[param]:
            return (False, 'credential %s differs from the accepted INVITE '
                    '(stale or modified)' % param)
    if 'offer-proof' in inv or 'offer-proof' in ack:
        return (False, 'offer-proof must not appear in Authorization '
                '(it belongs only in the 2xx Authentication-Info)')
    if 'answer-proof' not in ack:
        return (False, 'answer-proof absent from the ACK Authorization')
    allowed = set(CREDENTIAL_PARAMS) | set(EXT_CREDENTIAL_PARAMS) \
        | {ANSWER_PROOF_PARAM}
    extra = set(ack) - allowed
    if extra:
        return (False, 'unexpected parameter(s) in the ACK Authorization: '
                '%s' % ','.join(sorted(extra)))
    return (True, None)


def auth_info_value(invite_auth_value, offer_proof_b64):
    """Build the 2xx Authentication-Info value: the accepted INVITE
    credentials UNMODIFIED + offer-proof (via append_proof_param)."""
    return append_proof_param(invite_auth_value, OFFER_PROOF_PARAM,
                              offer_proof_b64)
