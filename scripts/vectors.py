#!/usr/bin/env python3
#
# SIP25519 test-vector generator and spec-example (re)writer.
#
# This script is fully self-contained: it uses only the Python standard
# library (hashlib, hmac, base64, json, xml.etree).  It embeds from-scratch,
# test-only implementations of X25519 (RFC 7748) and Ristretto255
# (RFC 9496) that are validated at run time against the pinned RFC vectors.
# It therefore reproduces the draft §14 / §7 / §8 / §9 / §13 examples and the
# machine-readable fixtures deterministically WITHOUT depending on the local
# sip25519 (sippy) checkout or the eddsa C wheel -- i.e. it is reproducible
# in CI on a plain Ubuntu image.  (An optional system libsodium cross-check
# is used only when the shared library is importable; it is never required.)
#
# The fixed, test-only inputs are taken from the B2BUA reference tests:
#   - X25519: the RFC 7748 6.1 fixed keys (alice A / bob B).
#   - Ristretto255: the reference-test seed scalars (bytes 1..32 / 33..64
#     reduced mod L) and the deterministic commitment (Schnorr nonce) scalars
#     r = 7 (server proof) and r = 11, 13, 17 (UAC proofs) plus 19, 23 for
#     the clean-SDP coverage vectors, and r = 29 (offerless-INVITE proof),
#     r = 37 (server Offer-Proof) and r = 31 (client Answer-Proof) for the
#     proposed late-offer extension (draft section 13).
#
# Modes:
#   --emit            (re)write the machine-readable fixtures under vectors/
#   --selftest        validate the embedded group references against RFC vectors
#   --write XML       replace the target section artwork / the whole §13 section
#                     in XML by section anchor (preserving all outside content)
#   --check XML       verify those sections match the generated content
#   --check-fixtures  recompute every fixture value and confirm it matches
#
# It NEVER writes to the working draft unless an explicit --write XML is given.
#

import argparse
import base64
import hashlib
import hmac as _hmac
import json
import os
import sys
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VDIR = os.path.join(ROOT, 'vectors')


# ===========================================================================
# b64url helpers (unpadded, RFC 4648 §5)
# ===========================================================================
def b64u(data):
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b'=').decode('ascii')


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def le32(n):
    return n.to_bytes(32, 'little')


# ===========================================================================
# X25519 (RFC 7748) -- from-scratch curve25519 (affine short-Montgomery).
# Test-only, variable-time, used only to derive fixed test vectors.
# ===========================================================================
_P25519 = 2 ** 255 - 19
_A = 486662


def _x25519_inv(x):
    return pow(x, _P25519 - 2, _P25519)


def _x25519_sqrt(r):
    s = pow(r, (_P25519 + 3) // 8, _P25519)
    if (s * s - r) % _P25519 != 0:
        s = s * pow(2, (_P25519 - 1) // 4, _P25519) % _P25519
    return s


def _x25519_on_curve(u, v):
    return (v * v - (u * u * u + _A * u * u + u) % _P25519) % _P25519 == 0


def _x25519_recover_v(u):
    r = (u * ((u * u + _A * u + 1) % _P25519)) % _P25519
    return _x25519_sqrt(r)


def _x25519_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    u1, v1 = P
    u2, v2 = Q
    if u1 == u2 and (v1 + v2) % _P25519 == 0:
        return None
    if u1 == u2 and v1 == v2:
        m = (3 * u1 * u1 % _P25519 + 2 * _A * u1 % _P25519 + 1) * _x25519_inv(2 * v1 % _P25519) % _P25519
    else:
        m = (v2 - v1) * _x25519_inv((u2 - u1) % _P25519) % _P25519
    u3 = (m * m - _A - u1 - u2) % _P25519
    v3 = (m * (u1 - u3) - v1) % _P25519
    assert _x25519_on_curve(u3, v3)
    return (u3, v3)


def _x25519_mul(k, P):
    R = None
    while k:
        if k & 1:
            R = _x25519_add(R, P)
        P = _x25519_add(P, P)
        k >>= 1
    return R


def _clamp(scalar32):
    b = bytearray(scalar32)
    b[0] &= 0xf8
    b[31] &= 0x7f
    b[31] |= 0x40
    return int.from_bytes(bytes(b), 'little')


def x25519(scalar32, u32):
    k = _clamp(scalar32)
    u = int.from_bytes(u32, 'little')
    if u in (0, 1, _P25519 - 1):
        return (0).to_bytes(32, 'little')
    R = _x25519_mul(k, (u, _x25519_recover_v(u)))
    if R is None:
        return (0).to_bytes(32, 'little')
    return R[0].to_bytes(32, 'little')


def x25519_base(scalar32):
    return x25519(scalar32, (9).to_bytes(32, 'little'))


# ===========================================================================
# Ristretto255 (RFC 9496) -- from-scratch Edwards group law (test-only).
# ===========================================================================
P = 2 ** 255 - 19
D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
L = 2 ** 252 + 27742317777372353535851937790883648493

_SQRT_M1 = pow(2, (P - 1) // 4, P)
_A_MINUS_D = (-1 - D) % P
_INV_A_MINUS_D = pow(_A_MINUS_D, P - 2, P)
_r1 = pow(_INV_A_MINUS_D, (P + 3) // 8, P)
_z = pow(_INV_A_MINUS_D, (P - 5) // 8, P)
if (_r1 * _r1 - _INV_A_MINUS_D) * _z % P == 0:
    _INVSQRT_A_MINUS_D = _r1
else:
    _INVSQRT_A_MINUS_D = _r1 * _SQRT_M1 % P


def _is_neg(a):
    return a & 1


def _sqrt_ratio_m1(u, v):
    u, v = u % P, v % P
    r = (u * pow(v, 3, P)) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    check = v * r * r % P
    correct = (check == u)
    flipped = (check == (-u) % P)
    flipped_i = (check == (-u * _SQRT_M1) % P)
    if flipped or flipped_i:
        r = r * _SQRT_M1 % P
    if _is_neg(r):
        r = -r % P
    return (correct or flipped), r


def _add_pt(P1, P2):
    x1, y1 = P1
    x2, y2 = P2
    x3 = (x1 * y2 + y1 * x2) * pow(1 + D * x1 * x2 * y1 * y2, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - D * x1 * x2 * y1 * y2, P - 2, P) % P
    return (x3, y3)


def _basepoint():
    y = 4 * pow(5, -1, P) % P
    x2 = (y * y - 1) * pow(1 + D * y * y, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        x = x * _SQRT_M1 % P
    if x % 2 != 0:
        x = -x % P
    return (x, y)


_B = _basepoint()


def _decode(enc):
    s = int.from_bytes(enc, 'little')
    if s >= P:
        return None
    if _is_neg(s):
        return None
    ss = s * s % P
    u1 = (1 - ss) % P
    u2 = (1 + ss) % P
    u2_sqr = u2 * u2 % P
    v = (-(D * u1 * u1) - u2_sqr) % P
    was_square, invsqrt = _sqrt_ratio_m1(1, v * u2_sqr % P)
    den_x = invsqrt * u2 % P
    den_y = invsqrt * den_x * v % P
    x = 2 * s * den_x % P
    if _is_neg(x):
        x = -x % P
    y = u1 * den_y % P
    t = x * y % P
    if not was_square or _is_neg(t) or y == 0:
        return None
    return (x, y, t)


def _encode(pt):
    x0, y0 = pt
    z0, t0 = 1, x0 * y0 % P
    u1 = (z0 + y0) * (z0 - y0) % P
    u2 = x0 * y0 % P
    _, invsqrt = _sqrt_ratio_m1(1, u1 * u2 * u2 % P)
    den1 = invsqrt * u1 % P
    den2 = invsqrt * u2 % P
    z_inv = den1 * den2 * t0 % P
    ix0 = x0 * _SQRT_M1 % P
    iy0 = y0 * _SQRT_M1 % P
    ench = den1 * _INVSQRT_A_MINUS_D % P
    rotate = _is_neg(t0 * z_inv % P)
    x = iy0 if rotate else x0
    y = ix0 if rotate else y0
    den_inv = ench if rotate else den2
    if _is_neg(x * z_inv % P):
        y = -y % P
    s = den_inv * (z0 - y) % P
    if _is_neg(s):
        s = -s % P
    return le32(s)


def _mul(n, pt=None):
    if pt is None:
        pt = _B
    acc = (0, 1)
    n %= L
    while n:
        if n & 1:
            acc = _add_pt(acc, pt)
        pt = _add_pt(pt, pt)
        n >>= 1
    return acc


def r25519_derive(secret_le32):
    x = int.from_bytes(secret_le32, 'little')
    return _encode(_mul(x))


def r25519_point(enc):
    d = _decode(enc)
    if d is None:
        return None
    return (d[0], d[1])


def r25519_canonical(enc):
    return _decode(enc) is not None


# ===========================================================================
# Transcript framing (draft section 5)
# ===========================================================================
def transcript(label, fields):
    out = bytearray(label.encode('ascii'))
    out.append(0x0A)
    for name, value in fields:
        if isinstance(value, str):
            value = value.encode('utf-8')
        out += name.encode('ascii')
        out.append(0x3A)
        out += str(len(value)).encode('ascii')
        out.append(0x3A)
        out += bytes(value)
        out.append(0x0A)
    return bytes(out)


def _reduce_hash(b32):
    return int.from_bytes(b32, 'little') % L


# ===========================================================================
# HKDF-SHA256 (RFC 5869)
# ===========================================================================
def hkdf_sha256(ikm, salt, info, length):
    if not salt:
        salt = b'\x00' * 32
    prk = _hmac.new(bytes(salt), bytes(ikm), hashlib.sha256).digest()
    out = b''
    t = b''
    i = 1
    while len(out) < length:
        t = _hmac.new(prk, t + bytes(info) + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


# ===========================================================================
# Algorithm computations (pure-Python, draft formulas).  Each returns a dict
# of every intermediate so the fixtures can publish the full derivation.
# ===========================================================================
ALG_HKDF = 'X25519-HKDF-SHA256'
ALG_HMAC = 'X25519-HMAC-SHA256'
ALG_R25519 = 'R25519-SCHNORR-SHA256'

_LABELS = {
    'hkdf_salt': 'SIP-Digest-X25519-HKDF-SHA256-salt-v1',
    'hkdf_info': 'SIP-Digest-X25519-HKDF-SHA256-info-v1',
    'hkdf_ha1': 'SIP-Digest-X25519-HKDF-SHA256-HA1-v1',
    'hkdf_ha2': 'SIP-Digest-X25519-HKDF-SHA256-HA2-v1',
    'hkdf_resp': 'SIP-Digest-X25519-HKDF-SHA256-response-v1',
    'hmac_key': 'SIP-Digest-X25519-HMAC-SHA256-key-v1',
    'hmac_resp': 'SIP-Digest-X25519-HMAC-SHA256-response-v1',
    'r_srv': 'SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-v1',
    'r_srv_c': 'SIP-Digest-R25519-SCHNORR-SHA256-ServerChallenge-c-v1',
    'r_uac': 'SIP-Digest-R25519-SCHNORR-SHA256-UAC-v1',
    'r_uac_c': 'SIP-Digest-R25519-SCHNORR-SHA256-UAC-c-v1',
    # Proposed late-offer extension (draft section 13).
    'lo_srv': 'SIP25519-LateOffer-ServerProof-v1',
    'lo_cli': 'SIP25519-LateOffer-ClientProof-v1',
    'lo_hkdf_salt': 'SIP-Digest-X25519-HKDF-SHA256-late-offer-salt-v1',
    'lo_hkdf_srv_info': 'SIP-Digest-X25519-HKDF-SHA256-late-offer-server-v1',
    'lo_hkdf_cli_info': 'SIP-Digest-X25519-HKDF-SHA256-late-offer-client-v1',
    'lo_hmac_salt': 'SIP-Digest-X25519-HMAC-SHA256-late-offer-salt-v1',
    'lo_hmac_srv_info': 'SIP-Digest-X25519-HMAC-SHA256-late-offer-server-v1',
    'lo_hmac_cli_info': 'SIP-Digest-X25519-HMAC-SHA256-late-offer-client-v1',
    'lo_r_srv_c': 'SIP-Digest-R25519-SCHNORR-SHA256-LateOfferServer-c-v1',
    'lo_r_cli_c': 'SIP-Digest-R25519-SCHNORR-SHA256-LateOfferClient-c-v1',
}


def _body_hash(qop, body):
    return b'' if qop == 'auth' else hashlib.sha256(bytes(body)).digest()


def compute_hkdf(z, client_pubkey, server_pubkey, username, realm, method,
                 digest_uri, qop, body, nonce, nc, cnonce):
    algorithm = ALG_HKDF
    salt = transcript(_LABELS['hkdf_salt'], [('nonce', nonce), ('cnonce', cnonce)])
    info = transcript(_LABELS['hkdf_info'], [
        ('algorithm', algorithm), ('username', username), ('realm', realm),
        ('nonce', nonce), ('cnonce', cnonce),
        ('server-pubkey', server_pubkey), ('client-pubkey', client_pubkey)])
    k = hkdf_sha256(z, salt, info, 32)
    ha1 = hashlib.sha256(transcript(_LABELS['hkdf_ha1'], [
        ('username', username), ('realm', realm), ('K', k)])).digest()
    bh = _body_hash(qop, body)
    ha2 = hashlib.sha256(transcript(_LABELS['hkdf_ha2'], [
        ('method', method), ('digest-uri', digest_uri), ('qop', qop),
        ('body-hash', bh)])).digest()
    response = hashlib.sha256(transcript(_LABELS['hkdf_resp'], [
        ('HA1', ha1), ('nonce', nonce), ('nc', nc), ('cnonce', cnonce),
        ('qop', qop), ('HA2', ha2)])).hexdigest()
    return {
        'shared_secret': z.hex(), 'shared_secret_b64url': b64u(z),
        'all_zero': z == b'\x00' * 32,
        'salt': salt.hex(), 'info': info.hex(), 'K': k.hex(),
        'HA1': ha1.hex(), 'body_hash': bh.hex(), 'HA2': ha2.hex(),
        'response': response,
    }


def compute_hmac(z, client_pubkey, server_pubkey, username, realm, method,
                 digest_uri, qop, body, nonce, nc, cnonce):
    algorithm = ALG_HMAC
    k = hashlib.sha256(transcript(_LABELS['hmac_key'], [
        ('Z', z), ('algorithm', algorithm), ('username', username),
        ('realm', realm), ('nonce', nonce), ('cnonce', cnonce),
        ('server-pubkey', server_pubkey), ('client-pubkey', client_pubkey)])).digest()
    bh = _body_hash(qop, body)
    t = transcript(_LABELS['hmac_resp'], [
        ('username', username), ('realm', realm), ('nonce', nonce),
        ('nc', nc), ('cnonce', cnonce), ('qop', qop), ('method', method),
        ('digest-uri', digest_uri), ('body-hash', bh),
        ('server-pubkey', server_pubkey), ('client-pubkey', client_pubkey)])
    response = _hmac.new(k, t, hashlib.sha256).hexdigest()
    return {
        'shared_secret': z.hex(), 'shared_secret_b64url': b64u(z),
        'all_zero': z == b'\x00' * 32,
        'K': k.hex(), 'body_hash': bh.hex(), 'transcript': t.hex(),
        'response': response,
    }


def compute_r25519_server_proof(secret, r_le32, client_challenge, method,
                                digest_uri, realm, nonce, qop_list):
    algorithm = ALG_R25519
    x = int.from_bytes(secret, 'little')
    r = int.from_bytes(r_le32, 'little')
    A_s = r25519_derive(secret)
    t = transcript(_LABELS['r_srv'], [
        ('algorithm', algorithm), ('method', method), ('digest-uri', digest_uri),
        ('realm', realm), ('nonce', nonce), ('qop-list', qop_list),
        ('server-pubkey', A_s), ('client-challenge', client_challenge)])
    R_s = _encode(_mul(r))
    ct = transcript(_LABELS['r_srv_c'], [('T_srv_chal', t), ('R_s', R_s)])
    c_s = _reduce_hash(hashlib.sha256(ct).digest())
    s_s = (r + c_s * x) % L
    proof = R_s + le32(s_s)
    return {
        'private_scalar': secret.hex(), 'server_pubkey': A_s.hex(),
        'server_pubkey_b64url': b64u(A_s),
        'commitment_scalar': r, 'commitment_le32': r_le32.hex(),
        'T_srv_chal': t.hex(), 'challenge_transcript': ct.hex(),
        'R_s': R_s.hex(), 'R_s_b64url': b64u(R_s),
        'c_s': '%x' % c_s, 's_s': '%x' % s_s,
        'server_response': proof.hex(), 'server_response_b64url': b64u(proof),
    }


def compute_r25519_uac_proof(secret, r_le32, username, realm, nonce, nc,
                             cnonce, qop, method, digest_uri, body, A_s):
    algorithm = ALG_R25519
    x = int.from_bytes(secret, 'little')
    r = int.from_bytes(r_le32, 'little')
    A_c = r25519_derive(secret)
    bh = _body_hash(qop, body)
    t = transcript(_LABELS['r_uac'], [
        ('algorithm', algorithm), ('username', username), ('realm', realm),
        ('nonce', nonce), ('nc', nc), ('cnonce', cnonce), ('qop', qop),
        ('method', method), ('digest-uri', digest_uri), ('body-hash', bh),
        ('server-pubkey', A_s), ('client-pubkey', A_c)])
    R_c = _encode(_mul(r))
    ct = transcript(_LABELS['r_uac_c'], [('T_uac', t), ('R_c', R_c)])
    c_c = _reduce_hash(hashlib.sha256(ct).digest())
    s_c = (r + c_c * x) % L
    proof = R_c + le32(s_c)
    return {
        'private_scalar': secret.hex(), 'client_pubkey': A_c.hex(),
        'client_pubkey_b64url': b64u(A_c),
        'commitment_scalar': r, 'commitment_le32': r_le32.hex(),
        'body_hash': bh.hex(), 'T_uac': t.hex(), 'challenge_transcript': ct.hex(),
        'R_c': R_c.hex(), 'R_c_b64url': b64u(R_c),
        'c_c': '%x' % c_c, 's_c': '%x' % s_c,
        'response': proof.hex(), 'response_b64url': b64u(proof),
    }


# ===========================================================================
# Fixed test-only inputs (from the B2BUA reference tests).
# ===========================================================================
# --- RFC 7748 6.1 fixed X25519 keys ---
RFC7748_A = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
RFC7748_A_PK = bytes.fromhex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
RFC7748_B = bytes.fromhex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
RFC7748_B_PK = bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
RFC7748_K = bytes.fromhex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')

# --- Ristretto255 reference-test seed scalars ---
_SEED_S = int.from_bytes(bytes(range(1, 33)), 'little')
_SEED_C = int.from_bytes(bytes(range(33, 65)), 'little')
SS = (_SEED_S % L).to_bytes(32, 'little')   # server private scalar
CS = (_SEED_C % L).to_bytes(32, 'little')   # client private scalar
CC = bytes(range(24))                        # client-challenge (24 B)
A_S = r25519_derive(SS)
A_C = r25519_derive(CS)

# --- Pinned B2BUA reference-test outputs (cross-check anchors) ---
PINS = {
    'A_S': '5c5591cf52971590320f7e9f6da33cff9fa3fea7ad079096f4d36ea691487f36',
    'A_C': 'ac4de9720c9642796b3897b38967837dfa007dd69d19ad94b018cb92a7d4e53e',
    'SRV': ('44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d'
            '6dc5821ec2c24414ee041259a1b16948d5b00ea096b118e33aee5b92cad8b300'),
    'UAC1': ('bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42'
             '774342d0dbd74b2a7d92e9cc9c791b9da31862fa05ad8de3dddc0e1ade7ada0a'),
    'UAC2': ('aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f'
             '40e718151c11d54a346d91fab0abad09d159d5d6483477640484ce522613c800'),
    'UAC3': ('682802b3c90112e0f4e7d985e423cd2b16c5bfa63d9c967c52bb6cb7fea7ea7e'
             '1b2e6bd3eb64ca32db8656201b7823bfada0adab8627dea7bc465cab4f89ae0f'),
}

# --- Canonical SIP context (shared by every example) ---
REALM = 'sip.example.net'
NONCE = 'NQ7x0vR3VnP0aK9fW6tDHA'
URI = 'sip:bob@sip.example.net'
QOPL = 'auth,auth-int'
METHOD = 'INVITE'
CNONCE = '0a1b2c3d4e5f6789'
NC = '00000001'
# B2BUA reference-test auth-int body (exact entity octets).
BODY_REF = ('v=0\r\no=alice 1 1 IN IP4 1.2.3.4\r\n'
            'm=audio 49170 RTP/AVP 0 8\r\n').encode() + b'\xc3\xa9\xff'
# Clean, readable SDP offer (in the INVITE) and answer (in the 200 OK) used
# for the spec section-13 examples.
SDP_OFFER = (b'v=0\r\n'
             b'o=alice 2890844526 2890844526 IN IP4 192.0.2.1\r\n'
             b's=-\r\n'
             b'c=IN IP4 192.0.2.1\r\n'
             b't=0 0\r\n'
             b'm=audio 49170 RTP/AVP 0\r\n'
             b'a=rtpmap:0 PCMU/8000\r\n')
SDP_ANSWER = (b'v=0\r\n'
              b'o=bob 2890844526 2890844527 IN IP4 192.0.2.2\r\n'
              b's=-\r\n'
              b'c=IN IP4 192.0.2.2\r\n'
              b't=0 0\r\n'
              b'm=audio 49170 RTP/AVP 0\r\n'
              b'a=rtpmap:0 PCMU/8000\r\n')
SDP = SDP_OFFER  # the auth-int request body is the offer

# --- SIP addressing / transaction context for the section-13 messages ---
# RFC 3261 section 22.2 / 8.1.3.5 authenticated retry: the 401 is ACKed on the
# ORIGINAL branch with the ORIGINAL numeric CSeq; the authenticated INVITE uses
# CSeq+1 and a FRESH branch; the dialog ACK uses a new branch, the 200 To tag,
# and targets the 200 Contact.
SIP = {
    'from_disp': 'Alice',
    'from_uri': 'sip:alice@example.org',
    'from_tag': '1928301774',
    'to_uri': 'sip:bob@sip.example.net',
    'call_id': 'a84b4c76e66710@example.org',
    'contact': 'sip:alice@client.example.org:5061;transport=TLS',
    'via_host': 'client.example.org:5061',
    'max_forwards': 70,
    'cseq0': 314159,                 # initial INVITE numeric CSeq
    'cseq1': 314160,                 # authenticated INVITE numeric CSeq (cseq0 + 1)
    'branch0': 'z9hG4bK776asdhds',   # initial INVITE
    'branch1': 'z9hG4bK887asdhds',   # authenticated INVITE (fresh branch)
    'branch2': 'z9hG4bK998asdhds',   # dialog ACK (new branch)
    'tag_401': 'a6c85cf',            # To tag on the 401
    'tag_200': 'b7d96dg',            # To tag on the 200 OK
    'target': 'sip:bob@sip.example.net',
    'target_contact': 'sip:bob@sip.example.net:5061;transport=TLS',  # 200 Contact
}

# --- Proposed late-offer extension (draft section 13): fixed test context ---
# The 2xx late offer reuses the "bob" SDP octets and the ACK answer reuses
# the "alice" SDP octets, so the exact offer/answer bytes are the same
# constants as the section-14 examples.
LATE_OFFER_TAG = 'SIP25519-LATE-OFFER'
LATE = {
    'ack_cseq': str(SIP['cseq1']),      # dialog ACK CSeq == authenticated INVITE CSeq
    'contact': SIP['target_contact'],   # 2xx Contact URI (== ACK request-target)
    'offer': SDP_ANSWER,                # exact 2xx SDP late offer octets
    'answer': SDP_OFFER,                # exact ACK SDP answer octets
}
R_LATE_INVITE = le32(29)   # R25519 commitment for the offerless-INVITE proof
R_LATE_SRV = le32(37)      # R25519 commitment for the server Offer-Proof
R_LATE_CLI = le32(31)      # R25519 commitment for the client Answer-Proof


# ===========================================================================
# Proposed late-offer extension (draft section 13).
# ===========================================================================
def _late_pubkeys(algorithm):
    if algorithm == ALG_R25519:
        return A_S, A_C
    return RFC7748_B_PK, RFC7748_A_PK


def late_offer_t_srv(algorithm, response_invite, username='alice',
                     nonce=NONCE, nc_inv=NC, cnonce_inv=CNONCE,
                     call_id=SIP['call_id'], from_tag=SIP['from_tag'],
                     to_tag=SIP['tag_200'], cseq=LATE['ack_cseq'],
                     contact=LATE['contact'], offer=LATE['offer']):
    """Server proof transcript: the exact offer octets (SHA-256), the
    accepted INVITE proof/context, the option selection, the 2xx Contact,
    and the dialog identifiers."""
    spk, cpk = _late_pubkeys(algorithm)
    return transcript(_LABELS['lo_srv'], [
        ('algorithm', algorithm), ('realm', REALM), ('username', username),
        ('call-id', call_id), ('from-tag', from_tag), ('to-tag', to_tag),
        ('cseq', cseq), ('contact', contact), ('option-tag', LATE_OFFER_TAG),
        ('nonce', nonce), ('nc-invite', nc_inv), ('cnonce-invite', cnonce_inv),
        ('response-invite', response_invite),
        ('server-pubkey', spk), ('client-pubkey', cpk),
        ('offer-hash', hashlib.sha256(offer).digest()),
    ])


def late_offer_t_cli(algorithm, response_invite, offer_proof,
                     username='alice', nonce=NONCE, nc_inv=NC,
                     cnonce_inv=CNONCE, call_id=SIP['call_id'],
                     from_tag=SIP['from_tag'], to_tag=SIP['tag_200'],
                     cseq=LATE['ack_cseq'], contact=LATE['contact'],
                     offer=LATE['offer'], answer=LATE['answer']):
    """Client proof transcript: commits to the verified server proof
    (raw offer-proof octets), the exact offer, and the exact answer,
    under the same context as the server proof transcript."""
    spk, cpk = _late_pubkeys(algorithm)
    return transcript(_LABELS['lo_cli'], [
        ('algorithm', algorithm), ('realm', REALM), ('username', username),
        ('call-id', call_id), ('from-tag', from_tag), ('to-tag', to_tag),
        ('cseq', cseq), ('contact', contact), ('option-tag', LATE_OFFER_TAG),
        ('nonce', nonce), ('nc-invite', nc_inv), ('cnonce-invite', cnonce_inv),
        ('response-invite', response_invite),
        ('server-pubkey', spk), ('client-pubkey', cpk),
        ('offer-hash', hashlib.sha256(offer).digest()),
        ('offer-proof', bytes(offer_proof)),
        ('answer-hash', hashlib.sha256(answer).digest()),
    ])


def _late_hkdf_keys():
    z = RFC7748_K
    salt = transcript(_LABELS['lo_hkdf_salt'], [('nonce', NONCE),
                                                ('nc-invite', NC),
                                                ('cnonce-invite', CNONCE)])

    def info(label):
        return transcript(label, [
            ('algorithm', ALG_HKDF), ('username', 'alice'), ('realm', REALM),
            ('server-pubkey', RFC7748_B_PK), ('client-pubkey', RFC7748_A_PK)])
    return (hkdf_sha256(z, salt, info(_LABELS['lo_hkdf_srv_info']), 32),
            hkdf_sha256(z, salt, info(_LABELS['lo_hkdf_cli_info']), 32),
            salt.hex())


def _late_hmac_keys():
    z = RFC7748_K
    salt = transcript(_LABELS['lo_hmac_salt'], [('nonce', NONCE),
                                                ('nc-invite', NC),
                                                ('cnonce-invite', CNONCE)])

    def info(label):
        return transcript(label, [
            ('algorithm', ALG_HMAC), ('username', 'alice'), ('realm', REALM),
            ('server-pubkey', RFC7748_B_PK), ('client-pubkey', RFC7748_A_PK)])
    return (hkdf_sha256(z, salt, info(_LABELS['lo_hmac_srv_info']), 32),
            hkdf_sha256(z, salt, info(_LABELS['lo_hmac_cli_info']), 32),
            salt.hex())


def compute_late_offer_hkdf(response_invite):
    """X25519-HKDF-SHA256: HKDF-derived role-separated keys; the
    Offer-Proof and Answer-Proof are HMAC-SHA256 over T_srv / T_cli."""
    k_srv, k_cli, salt_hex = _late_hkdf_keys()
    t_srv = late_offer_t_srv(ALG_HKDF, response_invite)
    srv = _hmac.new(k_srv, t_srv, hashlib.sha256).digest()
    t_cli = late_offer_t_cli(ALG_HKDF, response_invite, srv)
    cli = _hmac.new(k_cli, t_cli, hashlib.sha256).digest()
    return {'salt': salt_hex, 'K_srv': k_srv.hex(), 'K_cli': k_cli.hex(),
            'server': {'transcript': t_srv.hex(), 'key': k_srv.hex(),
                       'proof': srv.hex(), 'proof_b64url': b64u(srv)},
            'client': {'transcript': t_cli.hex(), 'key': k_cli.hex(),
                       'proof': cli.hex(), 'proof_b64url': b64u(cli)}}


def compute_late_offer_hmac(response_invite):
    """X25519-HMAC-SHA256: HKDF-derived role-separated keys; the
    Offer-Proof and Answer-Proof are HMAC-SHA256 over T_srv / T_cli."""
    k_srv, k_cli, salt_hex = _late_hmac_keys()
    t_srv = late_offer_t_srv(ALG_HMAC, response_invite)
    srv = _hmac.new(k_srv, t_srv, hashlib.sha256).digest()
    t_cli = late_offer_t_cli(ALG_HMAC, response_invite, srv)
    cli = _hmac.new(k_cli, t_cli, hashlib.sha256).digest()
    return {'salt': salt_hex, 'K_srv': k_srv.hex(), 'K_cli': k_cli.hex(),
            'server': {'transcript': t_srv.hex(), 'key': k_srv.hex(),
                       'proof': srv.hex(), 'proof_b64url': b64u(srv)},
            'client': {'transcript': t_cli.hex(), 'key': k_cli.hex(),
                       'proof': cli.hex(), 'proof_b64url': b64u(cli)}}


def compute_late_offer_r25519(response_invite):
    """R25519-SCHNORR-SHA256: fresh role-separated Schnorr proofs with
    independent challenge labels and fresh nonces (r=37 server, r=31
    client)."""
    out = {}
    x_s = int.from_bytes(SS, 'little')
    r_s = int.from_bytes(R_LATE_SRV, 'little')
    t_srv = late_offer_t_srv(ALG_R25519, response_invite)
    R_s = _encode(_mul(r_s))
    ct_s = transcript(_LABELS['lo_r_srv_c'], [('T_srv', t_srv), ('R_s', R_s)])
    c_s = _reduce_hash(hashlib.sha256(ct_s).digest())
    s_s = (r_s + c_s * x_s) % L
    srv = R_s + le32(s_s)
    out['server'] = {'commitment_scalar': r_s, 'transcript': t_srv.hex(),
                     'challenge_transcript': ct_s.hex(), 'R_s': R_s.hex(),
                     'c_s': '%x' % c_s, 's_s': '%x' % s_s,
                     'proof': srv.hex(), 'proof_b64url': b64u(srv)}
    x_c = int.from_bytes(CS, 'little')
    r_c = int.from_bytes(R_LATE_CLI, 'little')
    t_cli = late_offer_t_cli(ALG_R25519, response_invite, srv)
    R_c = _encode(_mul(r_c))
    ct_c = transcript(_LABELS['lo_r_cli_c'], [('T_cli', t_cli), ('R_c', R_c)])
    c_c = _reduce_hash(hashlib.sha256(ct_c).digest())
    s_c = (r_c + c_c * x_c) % L
    cli = R_c + le32(s_c)
    out['client'] = {'commitment_scalar': r_c, 'transcript': t_cli.hex(),
                     'challenge_transcript': ct_c.hex(), 'R_c': R_c.hex(),
                     'c_c': '%x' % c_c, 's_c': '%x' % s_c,
                     'proof': cli.hex(), 'proof_b64url': b64u(cli)}
    return out


def verify_late_offer_mac(proof, key, t):
    """Client/server check of an X25519 Offer-Proof/Answer-Proof
    (HMAC-SHA256 under the role key, constant-time compare)."""
    try:
        got = bytes(proof)
    except Exception:
        return False
    return _hmac.compare_digest(got, _hmac.new(key, t, hashlib.sha256).digest())


def verify_late_offer_r25519(proof_b64, t, pub, label_c, t_name, r_name):
    """Schnorr verification under public key pub for transcript t with
    challenge label label_c.  Rejection rules mirror section 9.4:
    64 octets, canonical encodings, s < L."""
    try:
        raw = b64u_dec(proof_b64)
    except Exception:
        return False
    if len(raw) != 64:
        return False
    R, s_enc = raw[:32], raw[32:]
    if r25519_point(R) is None:
        return False
    s = int.from_bytes(s_enc, 'little')
    if s >= L:
        return False
    c = _reduce_hash(hashlib.sha256(transcript(
        label_c, [(t_name, t), (r_name, R)])).digest())
    lhs = _encode(_mul(s))
    rhs = _encode(_add_pt(r25519_point(R), _mul(c, r25519_point(pub))))
    return lhs == rhs


def build_late_offer():
    """Fixed, deterministic vectors for the proposed late-offer extension:
    the offerless-INVITE authentication (qop=auth-int over the empty body),
    the server Offer-Proof, the client Answer-Proof, and the rejection
    (negative) vectors including tampered offer, bad/missing/reflected
    server proofs, and the downgrade flow."""
    invite = {
        ALG_HKDF: compute_hkdf(RFC7748_K, RFC7748_A_PK, RFC7748_B_PK, 'alice',
                               REALM, METHOD, URI, 'auth-int', b'', NONCE, NC,
                               CNONCE),
        ALG_HMAC: compute_hmac(RFC7748_K, RFC7748_A_PK, RFC7748_B_PK, 'alice',
                               REALM, METHOD, URI, 'auth-int', b'', NONCE, NC,
                               CNONCE),
        ALG_R25519: compute_r25519_uac_proof(CS, R_LATE_INVITE, 'alice', REALM,
                                             NONCE, NC, CNONCE, 'auth-int',
                                             METHOD, URI, b'', A_S),
    }
    invite_resp = {
        ALG_HKDF: invite[ALG_HKDF]['response'],
        ALG_HMAC: invite[ALG_HMAC]['response'],
        ALG_R25519: invite[ALG_R25519]['response_b64url'],
    }
    proofs = {
        ALG_HKDF: compute_late_offer_hkdf(invite_resp[ALG_HKDF]),
        ALG_HMAC: compute_late_offer_hmac(invite_resp[ALG_HMAC]),
        ALG_R25519: compute_late_offer_r25519(invite_resp[ALG_R25519]),
    }

    # --- Verification oracles (client side: Offer-Proof, server side:
    # --- Answer-Proof) parameterized by transcript overrides.
    def srv_t(alg, **kw):
        return late_offer_t_srv(alg, invite_resp[alg], **kw)

    def cli_t(alg, proof, **kw):
        # proof: base64url of the raw server proof octets (as transmitted in
        # Offer-Proof); commit to the verified server proof.
        return late_offer_t_cli(alg, invite_resp[alg], b64u_dec(proof), **kw)

    def srv_verify(alg, proof_b64, **kw):
        if alg == ALG_R25519:
            return verify_late_offer_r25519(
                proof_b64, srv_t(alg, **kw), A_S, _LABELS['lo_r_srv_c'],
                'T_srv', 'R_s')
        return verify_late_offer_mac(b64u_dec(proof_b64),
                                     bytes.fromhex(proofs[alg]['K_srv']),
                                     srv_t(alg, **kw))

    def cli_verify(alg, proof_b64, **kw):
        if alg == ALG_R25519:
            return verify_late_offer_r25519(
                proof_b64, cli_t(alg, proofs[alg]['server']['proof_b64url'], **kw),
                A_C, _LABELS['lo_r_cli_c'], 'T_cli', 'R_c')
        return verify_late_offer_mac(
            b64u_dec(proof_b64), bytes.fromhex(proofs[alg]['K_cli']),
            cli_t(alg, proofs[alg]['server']['proof_b64url'], **kw))

    negative = []

    def add(alg, side, name, mutation, verifies):
        negative.append({'algorithm': alg, 'side': side, 'name': name,
                         'mutation': mutation, 'expected': 'reject',
                         'verifies': verifies})

    for alg in (ALG_HKDF, ALG_HMAC, ALG_R25519):
        p = proofs[alg]
        # Client-side: Offer-Proof verification.
        add(alg, 'client', 'tampered-offer',
            'one octet of the exact 2xx offer differs',
            srv_verify(alg, p['server']['proof_b64url'],
                       offer=LATE['offer'] + b'0'))
        add(alg, 'client', 'bad-server-proof',
            'Offer-Proof is all-zero (invalid MAC / invalid proof)',
            srv_verify(alg, b64u(b'\x00' * (64 if alg == ALG_R25519 else 32))))
        add(alg, 'client', 'reflected-client-proof',
            'the client Answer-Proof is reflected back as Offer-Proof',
            srv_verify(alg, p['client']['proof_b64url']))
        add(alg, 'client', 'reflected-foreign-server-proof',
            'server proof from another dialog (different Call-ID) is '
            'reflected into this 2xx',
            srv_verify(alg, p['server']['proof_b64url'],
                       call_id='other-call-id@example.org'))
        add(alg, 'client', 'mutated-contact',
            'the 2xx Contact URI in the transcript differs',
            srv_verify(alg, p['server']['proof_b64url'],
                       contact='sip:evil@attacker.example:5061'))
        # Server-side: Answer-Proof verification.
        add(alg, 'server', 'tampered-answer',
            'one octet of the exact ACK answer differs',
            cli_verify(alg, p['client']['proof_b64url'],
                       answer=LATE['answer'] + b'0'))
        add(alg, 'server', 'reflected-invite-proof',
            'the INVITE response/proof is reflected as Answer-Proof',
            cli_verify(alg, invite_resp[alg] if alg != ALG_R25519
                       else b64u(b64u_dec(invite_resp[alg]))))
        add(alg, 'server', 'reflected-foreign-answer-proof',
            'client proof from another dialog (different Call-ID) is '
            'reflected into this ACK',
            cli_verify(alg, p['client']['proof_b64url'],
                       call_id='other-call-id@example.org'))
    # Missing Offer-Proof: the extension is in effect (option tag echoed),
    # so the 2xx without an Offer-Proof MUST be rejected (no silent
    # downgrade).
    for alg in (ALG_HKDF, ALG_HMAC, ALG_R25519):
        negative.append({'algorithm': alg, 'side': 'client',
                         'name': 'missing-server-proof',
                         'mutation': '2xx echoes the option tag but carries '
                                     'no Offer-Proof header',
                         'expected': 'reject', 'verifies': None})

    return {
        'note': ('Proposed opt-in extension (draft section 13); test vectors '
                 'only.  Not part of the baseline algorithms and not yet '
                 'subject to cryptographic review, implementation, or IETF '
                 'registration.'),
        'option_tag': LATE_OFFER_TAG,
        'headers': {
            'Offer-Proof': 'UAS -> UAC, in the 2xx carrying the SDP late offer; '
                           'unpadded base64url of the raw server proof octets',
            'Answer-Proof': 'UAC -> UAS, in the dialog ACK carrying the SDP '
                            'answer; unpadded base64url of the raw client '
                            'proof octets',
        },
        'context': {
            'ack_cseq': LATE['ack_cseq'], 'contact': LATE['contact'],
            'call_id': SIP['call_id'], 'from_tag': SIP['from_tag'],
            'to_tag': SIP['tag_200'],
            'offer': {'hex': LATE['offer'].hex(), 'len': len(LATE['offer']),
                      'sha256': hashlib.sha256(LATE['offer']).hexdigest()},
            'answer': {'hex': LATE['answer'].hex(), 'len': len(LATE['answer']),
                       'sha256': hashlib.sha256(LATE['answer']).hexdigest()},
            'invite': {'nc': NC, 'cnonce': CNONCE, 'qop': 'auth-int',
                       'body': {'hex': '', 'len': 0,
                                'sha256': hashlib.sha256(b'').hexdigest()}},
        },
        'algorithms': {alg: {'invite_auth': invite[alg],
                             'server_proof': proofs[alg]['server'],
                             'client_proof': proofs[alg]['client']}
                       for alg in (ALG_HKDF, ALG_HMAC, ALG_R25519)},
        'negative_vectors': negative,
    }


# ===========================================================================
# RFC vector self-checks (validate the embedded group references)
# ===========================================================================
_RFC7748_A1 = {
    # (private_key, public_key, shared) triples from RFC 7748 6.1
    'a': (RFC7748_A, RFC7748_A_PK),
    'b': (RFC7748_B, RFC7748_B_PK),
    'k': (RFC7748_A, RFC7748_B_PK, RFC7748_K),
}

_RFC9496_A1 = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76",
    "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919",
    "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259",
    "da80862773358b466ffadfe0b3293ab3d9fd53c5ea6c955358f568322daf6a57",
    "e882b131016b52c1d3337080187cf768423efccbb517bb495ab812c4160ff44e",
    "f64746d3c92b13050ed8d80236a7f0007c3b3f962f5ba793d19a601ebb1df403",
    "44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d",
    "903293d8f2287ebe10e2374dc1a53e0bc887e592699f02d077d5263cdd55601c",
    "02622ace8f7303a31cafc63f8fc48fdc16e1c8c8d234b2f0d6685282a9076031",
    "20706fd788b2720a1ed2a5dad4952b01f413bcf0e7564de8cdc816689e2db95f",
    "bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42",
    "e4549ee16b9aa03099ca208c67adafcafa4c3f3e4e5303de6026e3ca8ff84460",
    "aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f",
    "46376b80f409b29dc2b5f6f0c52591990896e5716f41477cd30085ab7f10301e",
    "e0c418f7c8d9c4cdd7395b93ea124f3ad99021bb681dfc3302a9d99a2e53e64e",
]

_RFC9496_A2 = [
    "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "c940e5a4404157cfb1628b108db051a8d439e1a421394ec4ebccb9ec92a8ac78",
    "47cfc5497c53dc8e61c91d17fd626ffb1c49e2bca94eed052281b510b1117a24",
]


def selftest(verbose=True):
    problems = []

    # RFC 7748 6.1
    if x25519_base(RFC7748_A) != RFC7748_A_PK:
        problems.append('RFC7748: A public key mismatch')
    if x25519_base(RFC7748_B) != RFC7748_B_PK:
        problems.append('RFC7748: B public key mismatch')
    if x25519(RFC7748_A, RFC7748_B_PK) != RFC7748_K:
        problems.append('RFC7748: shared secret K mismatch')
    if x25519(RFC7748_B, RFC7748_A_PK) != RFC7748_K:
        problems.append('RFC7748: shared secret K (commutative) mismatch')

    # RFC 9496 A.1 (multiples of the base point)
    for k in range(len(_RFC9496_A1)):
        enc = _encode(_mul(k))
        if enc.hex() != _RFC9496_A1[k]:
            problems.append('RFC9496 A.1: multiple %d mismatch' % k)

    # RFC 9496 A.2 (invalid encodings must all be rejected)
    for h in _RFC9496_A2:
        if _decode(bytes.fromhex(h)) is not None:
            problems.append('RFC9496 A.2: invalid encoding %s accepted' % h[:12])

    # Pinned B2BUA reference vectors
    if A_S.hex() != PINS['A_S']:
        problems.append('pin A_S mismatch')
    if A_C.hex() != PINS['A_C']:
        problems.append('pin A_C mismatch')
    srv = compute_r25519_server_proof(SS, le32(7), CC, METHOD, URI, REALM, NONCE, QOPL)
    if srv['server_response'] != PINS['SRV']:
        problems.append('pin server proof (r=7) mismatch')
    u1 = compute_r25519_uac_proof(CS, le32(11), 'alice', REALM, NONCE, NC, CNONCE, 'auth', METHOD, URI, b'', A_S)
    if u1['response'] != PINS['UAC1']:
        problems.append('pin UAC1 (r=11) mismatch')
    u2 = compute_r25519_uac_proof(CS, le32(13), '', REALM, NONCE, NC, CNONCE, 'auth', METHOD, URI, b'', A_S)
    if u2['response'] != PINS['UAC2']:
        problems.append('pin UAC2 (r=13) mismatch')
    u3 = compute_r25519_uac_proof(CS, le32(17), 'alice', REALM, NONCE, NC, CNONCE, 'auth-int', METHOD, URI, BODY_REF, A_S)
    if u3['response'] != PINS['UAC3']:
        problems.append('pin UAC3 (r=17) mismatch')

    # Schnorr nonce uniqueness: no duplicate nonce under the same key for
    # distinct transcripts (a nonce reuse would leak the secret).
    nonce_ok, nonce_problems = check_nonce_uniqueness()
    problems.extend(nonce_problems)
    # SIP message structure: the RFC 3261 authenticated-retry flow.
    for algo_key, m in build_messages().items():
        s_ok, s_problems = check_sip_transaction(m['transaction'])
        for p in s_problems:
            problems.append('%s: %s' % (algo_key, p))
    # Proposed late-offer extension (draft section 13): message structure
    # (full flow + downgrade), client- and server-side verification, and the
    # rejection vectors.
    for algo_key, m in build_late_offer_messages().items():
        s_ok, s_problems = check_late_offer_transaction(m['transaction'])
        for p in s_problems:
            problems.append('late-offer %s: %s' % (algo_key, p))
        d_ok, d_problems = check_downgrade_transaction(m['downgrade'])
        for p in d_problems:
            problems.append('late-offer %s downgrade: %s' % (algo_key, p))
    c_ok, c_problems = check_late_offer_crypto()
    for p in c_problems:
        problems.append('late-offer: %s' % p)

    if verbose:
        if problems:
            for p in problems:
                print('SELFTEST FAIL:', p, file=sys.stderr)
        else:
            print('selftest: RFC7748, RFC9496 A.1/A.2, pinned B2BUA vectors, '
                  'SIP message structure, late-offer vectors, and nonce '
                  'uniqueness all pass.')
    return not problems


# ===========================================================================
# Optional libsodium cross-check (only when the shared library is present).
# ===========================================================================
def libsodium_crosscheck():
    """Best-effort X25519 oracle via system libsodium (ctypes, no install).
    Returns True if it ran and matched, None if libsodium was unavailable."""
    try:
        import ctypes
        try:
            lib = ctypes.CDLL('libsodium.so.23')
        except OSError:
            lib = ctypes.CDLL('libsodium.so')
    except OSError:
        return None

    def sc(n, p):
        out = ctypes.create_string_buffer(32)
        if lib.crypto_scalarmult(out, n, p) != 0:
            return None
        return bytes(out.raw)

    base9 = (9).to_bytes(32, 'little')
    ok = True
    # public keys (n * basepoint) and the shared secret must match the
    # pure-Python values for the fixed RFC 7748 keys.
    if sc(RFC7748_A, base9) != RFC7748_A_PK:
        ok = False
    if sc(RFC7748_B, base9) != RFC7748_B_PK:
        ok = False
    if sc(RFC7748_A, RFC7748_B_PK) != RFC7748_K:
        ok = False
    return ok


# ===========================================================================
# Vector construction (the fixed, deterministic test vectors).
# ===========================================================================
X25519_CASES = [
    ('auth-username',      'auth',     'alice', b''),
    ('auth-nousername',    'auth',     '',     b''),
    ('auth-int-username',  'auth-int', 'alice', SDP),
    ('auth-int-nousername', 'auth-int', '',    SDP),
]

# Ristretto255 UAC cases: (name, qop, username, body, commitment r, pinned)
R25519_UAC_CASES = [
    ('auth-username',        'auth',     'alice', b'',       le32(11), PINS['UAC1']),
    ('auth-nousername',      'auth',     '',     b'',       le32(13), PINS['UAC2']),
    ('auth-int-username-ref', 'auth-int', 'alice', BODY_REF, le32(17), PINS['UAC3']),
    ('auth-int-username',    'auth-int', 'alice', SDP,      le32(19), None),
    ('auth-int-nousername',  'auth-int', '',     SDP,      le32(23), None),
]
R25519_SERVER_R = le32(7)
R25519_SERVER_PIN = PINS['SRV']


def _inputs(username, qop, body):
    return {
        'username': username, 'username_absent': username == '',
        'qop': qop, 'method': METHOD, 'digest_uri': URI, 'realm': REALM,
        'nonce': NONCE, 'nc': NC, 'cnonce': CNONCE,
        'qop_list': QOPL,
        'body': body.hex(), 'body_len': len(body),
    }


_VECTORS_CACHE = None


def build_vectors(force=False):
    """Compute every fixed vector with all intermediates (pure-Python).
    Memoized (deterministic) so repeated calls within a run are cheap."""
    global _VECTORS_CACHE
    if _VECTORS_CACHE is not None and not force:
        return _VECTORS_CACHE
    # --- X25519-HKDF ---
    hkdf = []
    for name, qop, un, body in X25519_CASES:
        d = compute_hkdf(RFC7748_K, RFC7748_A_PK, RFC7748_B_PK, un, REALM,
                         METHOD, URI, qop, body, NONCE, NC, CNONCE)
        hkdf.append({'name': name, 'inputs': _inputs(un, qop, body), **d})
    # --- X25519-HMAC ---
    hmacr = []
    for name, qop, un, body in X25519_CASES:
        d = compute_hmac(RFC7748_K, RFC7748_A_PK, RFC7748_B_PK, un, REALM,
                         METHOD, URI, qop, body, NONCE, NC, CNONCE)
        hmacr.append({'name': name, 'inputs': _inputs(un, qop, body), **d})
    # --- R25519-SCHNORR: server proof ---
    srv = compute_r25519_server_proof(SS, R25519_SERVER_R, CC, METHOD, URI,
                                      REALM, NONCE, QOPL)
    server = {'name': 'server-challenge',
              'inputs': {'method': METHOD, 'digest_uri': URI, 'realm': REALM,
                         'nonce': NONCE, 'qop_list': QOPL,
                         'client_challenge': CC.hex(),
                         'client_challenge_b64url': b64u(CC)},
              'pinned_b2bua': R25519_SERVER_PIN, **srv}
    # --- R25519-SCHNORR: UAC proofs ---
    uac = []
    for name, qop, un, body, r, pin in R25519_UAC_CASES:
        d = compute_r25519_uac_proof(CS, r, un, REALM, NONCE, NC, CNONCE, qop,
                                     METHOD, URI, body, A_S)
        rec = {'name': name, 'inputs': _inputs(un, qop, body),
               'pinned_b2bua': pin, **d}
        uac.append(rec)
    _VECTORS_CACHE = {
        'X25519-HKDF-SHA256': {'vectors': hkdf},
        'X25519-HMAC-SHA256': {'vectors': hmacr},
        'R25519-SCHNORR-SHA256': {'server_proof': server, 'vectors': uac},
    }
    return _VECTORS_CACHE


def build_keys():
    return {
        'x25519': {
            'source': 'RFC 7748 section 6.1 fixed keys',
            'client': {'role': 'UAC (alice)',
                       'private_scalar': RFC7748_A.hex(),
                       'public_key': RFC7748_A_PK.hex(),
                       'public_key_b64url': b64u(RFC7748_A_PK)},
            'server': {'role': 'UAS (bob)',
                       'private_scalar': RFC7748_B.hex(),
                       'public_key': RFC7748_B_PK.hex(),
                       'public_key_b64url': b64u(RFC7748_B_PK)},
            'shared_secret': {'value': RFC7748_K.hex(),
                              'b64url': b64u(RFC7748_K)},
        },
        'r25519': {
            'source': 'B2BUA reference-test seed scalars (bytes 1..32 / 33..64, LE, mod L)',
            'server': {'role': 'UAS', 'private_scalar': SS.hex(),
                       'public_key': A_S.hex(), 'public_key_b64url': b64u(A_S)},
            'client': {'role': 'UAC', 'private_scalar': CS.hex(),
                       'public_key': A_C.hex(), 'public_key_b64url': b64u(A_C)},
            'client_challenge': {'value': CC.hex(), 'b64url': b64u(CC),
                                 'len': len(CC)},
        },
    }


# ===========================================================================
# SIP Digest header fragments (draft §6 / §7 / §8 / §9 header shapes).
# ===========================================================================
# Full SIP message builders (RFC 3261, CRLF).
# ===========================================================================
def _join(lines, body=b''):
    """Return the full SIP message as a latin-1 string (byte-faithful: the
    exact entity-body octets follow the header section).  Content-Length is
    set from the true byte length of the body."""
    text = '\r\n'.join(lines) + '\r\n\r\n'
    return (text.encode('ascii') + bytes(body)).decode('latin-1')


def _request(method, branch, cseq_num, to_tag, auth=None, body=b'',
             content_type=None, target=None, contact=True):
    lines = [
        '%s %s SIP/2.0' % (method, target or SIP['target']),
        'Via: SIP/2.0/TLS %s;branch=%s' % (SIP['via_host'], branch),
        'Max-Forwards: %d' % SIP['max_forwards'],
        'From: "%s" <%s>;tag=%s' % (SIP['from_disp'], SIP['from_uri'], SIP['from_tag']),
        ('To: <%s>;tag=%s' % (SIP['to_uri'], to_tag)) if to_tag
        else ('To: <%s>' % SIP['to_uri']),
        'Call-ID: %s' % SIP['call_id'],
        'CSeq: %d %s' % (cseq_num, method),
    ]
    if contact:
        lines.append('Contact: <%s>' % SIP['contact'])
    if auth is not None:
        lines.extend(folded_header('Authorization', 'Digest', auth).splitlines())
    if body:
        lines.append('Content-Type: %s' % content_type)
        lines.append('Content-Length: %d' % len(body))
    else:
        lines.append('Content-Length: 0')
    return _join(lines, body)


def _response(status, branch, cseq_num, cseq_method, to_tag, www_auth=None,
              contact=None, body=b'', content_type=None):
    lines = [
        'SIP/2.0 %s' % status,
        'Via: SIP/2.0/TLS %s;branch=%s' % (SIP['via_host'], branch),
        'Max-Forwards: %d' % (SIP['max_forwards'] - 1),
        'From: "%s" <%s>;tag=%s' % (SIP['from_disp'], SIP['from_uri'], SIP['from_tag']),
        'To: <%s>;tag=%s' % (SIP['to_uri'], to_tag),
        'Call-ID: %s' % SIP['call_id'],
        'CSeq: %d %s' % (cseq_num, cseq_method),
    ]
    if www_auth is not None:
        lines.extend(folded_header('WWW-Authenticate', 'Digest', www_auth).splitlines())
    if contact is not None:
        lines.append('Contact: <%s>' % contact)
    if body:
        lines.append('Content-Type: %s' % content_type)
        lines.append('Content-Length: %d' % len(body))
    else:
        lines.append('Content-Length: 0')
    return _join(lines, body)


def _ack(branch, cseq_num, to_tag, target):
    lines = [
        'ACK %s SIP/2.0' % target,
        'Via: SIP/2.0/TLS %s;branch=%s' % (SIP['via_host'], branch),
        'Max-Forwards: %d' % SIP['max_forwards'],
        'From: "%s" <%s>;tag=%s' % (SIP['from_disp'], SIP['from_uri'], SIP['from_tag']),
        'To: <%s>;tag=%s' % (SIP['to_uri'], to_tag),
        'Call-ID: %s' % SIP['call_id'],
        'CSeq: %d ACK' % cseq_num,
        'Content-Length: 0',
    ]
    return _join(lines)


def build_x25519_messages(algorithm, server_pubkey_b64, client_pubkey_b64,
                          auth_int_vec, auth_vec):
    """RFC 3261 authenticated-retry transaction (6 messages) for an X25519
    algorithm, plus a clearly separate no-username alternative Authorization
    (not part of the transaction)."""
    www = _challenge_param_list(algorithm, server_pubkey_b64)
    auth_full = _response_param_list(
        algorithm, client_pubkey_b64, auth_int_vec['response'], 'auth-int',
        username='alice')
    alt = header_display('Authorization', 'Digest', _response_param_list(
        algorithm, client_pubkey_b64, auth_vec['response'], 'auth', None))
    transaction = {
        'inv': _request('INVITE', SIP['branch0'], SIP['cseq0'], None,
                        body=SDP_OFFER, content_type='application/sdp'),
        '401': _response('401 Unauthorized', SIP['branch0'], SIP['cseq0'],
                         'INVITE', SIP['tag_401'], www_auth=www),
        'ack401': _ack(SIP['branch0'], SIP['cseq0'], SIP['tag_401'],
                       SIP['target']),
        'reinv': _request('INVITE', SIP['branch1'], SIP['cseq1'], None,
                          auth=auth_full, body=SDP_OFFER,
                          content_type='application/sdp'),
        '200': _response('200 OK', SIP['branch1'], SIP['cseq1'], 'INVITE',
                         SIP['tag_200'], contact=SIP['target_contact'],
                         body=SDP_ANSWER, content_type='application/sdp'),
        'ack200': _ack(SIP['branch2'], SIP['cseq1'], SIP['tag_200'],
                       SIP['target_contact']),
    }
    return {'transaction': transaction, 'alt': alt}


def build_r25519_messages(server_pubkey_b64, server_response_b64,
                          client_pubkey_b64, auth_int_vec, auth_vec,
                          client_challenge_b64):
    """RFC 3261 authenticated-retry transaction (6 messages) for R25519,
    including the pre-challenge Authorization, plus the no-username
    alternative Authorization."""
    pre = ['algorithm=' + ALG_R25519, 'client-challenge="%s"' % client_challenge_b64]
    www = _challenge_param_list(ALG_R25519, server_pubkey_b64, server_response_b64)
    auth_full = _response_param_list(
        ALG_R25519, client_pubkey_b64, auth_int_vec['response_b64url'],
        'auth-int', username='alice')
    alt = header_display('Authorization', 'Digest', _response_param_list(
        ALG_R25519, client_pubkey_b64, auth_vec['response_b64url'], 'auth',
        None))
    transaction = {
        'inv': _request('INVITE', SIP['branch0'], SIP['cseq0'], None, auth=pre,
                        body=SDP_OFFER, content_type='application/sdp'),
        '401': _response('401 Unauthorized', SIP['branch0'], SIP['cseq0'],
                         'INVITE', SIP['tag_401'], www_auth=www),
        'ack401': _ack(SIP['branch0'], SIP['cseq0'], SIP['tag_401'],
                       SIP['target']),
        'reinv': _request('INVITE', SIP['branch1'], SIP['cseq1'], None,
                          auth=auth_full, body=SDP_OFFER,
                          content_type='application/sdp'),
        '200': _response('200 OK', SIP['branch1'], SIP['cseq1'], 'INVITE',
                         SIP['tag_200'], contact=SIP['target_contact'],
                         body=SDP_ANSWER, content_type='application/sdp'),
        'ack200': _ack(SIP['branch2'], SIP['cseq1'], SIP['tag_200'],
                       SIP['target_contact']),
    }
    return {'transaction': transaction, 'alt': alt}


def build_messages():
    """Return {algorithm_key: {'transaction': {label: text}, 'alt': header}}
    for section 14."""
    v = build_vectors()
    hk = {c['name']: c for c in v[ALG_HKDF]['vectors']}
    hm = {c['name']: c for c in v[ALG_HMAC]['vectors']}
    r2 = {c['name']: c for c in v[ALG_R25519]['vectors']}
    out = {}
    out[ALG_HKDF] = build_x25519_messages(
        ALG_HKDF, b64u(RFC7748_B_PK), b64u(RFC7748_A_PK),
        hk['auth-int-username'], hk['auth-nousername'])
    out[ALG_HMAC] = build_x25519_messages(
        ALG_HMAC, b64u(RFC7748_B_PK), b64u(RFC7748_A_PK),
        hm['auth-int-username'], hm['auth-nousername'])
    out[ALG_R25519] = build_r25519_messages(
        b64u(A_S), v[ALG_R25519]['server_proof']['server_response_b64url'],
        b64u(A_C), r2['auth-int-username'], r2['auth-nousername'], b64u(CC))
    return out


# ===========================================================================
# Proposed late-offer extension: SIP transactions (draft section 13.9).
# ===========================================================================
def _late_offerless_invite(branch, cseq, auth_params):
    """Offerless INVITE: no body (Content-Length: 0), Supported option tag,
    optional (pre-challenge or full) Authorization."""
    lines = [
        'INVITE %s SIP/2.0' % SIP['target'],
        'Via: SIP/2.0/TLS %s;branch=%s' % (SIP['via_host'], branch),
        'Max-Forwards: %d' % SIP['max_forwards'],
        'From: "%s" <%s>;tag=%s' % (SIP['from_disp'], SIP['from_uri'], SIP['from_tag']),
        'To: <%s>' % SIP['to_uri'],
        'Call-ID: %s' % SIP['call_id'],
        'CSeq: %d INVITE' % cseq,
        'Contact: <%s>' % SIP['contact'],
        'Supported: %s' % LATE_OFFER_TAG,
    ]
    if auth_params is not None:
        lines.extend(folded_header('Authorization', 'Digest', auth_params).splitlines())
    lines.append('Content-Length: 0')
    return _join(lines)


def _late_200(offer, offer_proof_b64):
    """200 OK carrying the SDP late offer, the accepted option tag, and the
    server Offer-Proof."""
    lines = [
        'SIP/2.0 200 OK',
        'Via: SIP/2.0/TLS %s;branch=%s' % (SIP['via_host'], SIP['branch1']),
        'Max-Forwards: %d' % (SIP['max_forwards'] - 1),
        'From: "%s" <%s>;tag=%s' % (SIP['from_disp'], SIP['from_uri'], SIP['from_tag']),
        'To: <%s>;tag=%s' % (SIP['to_uri'], SIP['tag_200']),
        'Call-ID: %s' % SIP['call_id'],
        'CSeq: %d INVITE' % SIP['cseq1'],
        'Contact: <%s>' % SIP['target_contact'],
        'Supported: %s' % LATE_OFFER_TAG,
        'Offer-Proof: "%s"' % offer_proof_b64,
        'Content-Type: application/sdp',
        'Content-Length: %d' % len(offer),
    ]
    return _join(lines, offer)


def _late_downgrade_200(offer):
    """200 OK carrying the SDP late offer WITHOUT the option tag or any
    proof (downgrade to the baseline RFC 3261 late offer)."""
    lines = [
        'SIP/2.0 200 OK',
        'Via: SIP/2.0/TLS %s;branch=%s' % (SIP['via_host'], SIP['branch1']),
        'Max-Forwards: %d' % (SIP['max_forwards'] - 1),
        'From: "%s" <%s>;tag=%s' % (SIP['from_disp'], SIP['from_uri'], SIP['from_tag']),
        'To: <%s>;tag=%s' % (SIP['to_uri'], SIP['tag_200']),
        'Call-ID: %s' % SIP['call_id'],
        'CSeq: %d INVITE' % SIP['cseq1'],
        'Contact: <%s>' % SIP['target_contact'],
        'Content-Type: application/sdp',
        'Content-Length: %d' % len(offer),
    ]
    return _join(lines, offer)


def _late_answer_ack(answer, answer_proof_b64):
    """Dialog ACK carrying the SDP answer and the client Answer-Proof
    (separate continuation field; no Authorization, no copied credentials).
    Fresh branch, 2xx To tag, the INVITE numeric CSeq, target is the 2xx
    Contact."""
    lines = [
        'ACK %s SIP/2.0' % LATE['contact'],
        'Via: SIP/2.0/TLS %s;branch=%s' % (SIP['via_host'], SIP['branch2']),
        'Max-Forwards: %d' % SIP['max_forwards'],
        'From: "%s" <%s>;tag=%s' % (SIP['from_disp'], SIP['from_uri'], SIP['from_tag']),
        'To: <%s>;tag=%s' % (SIP['to_uri'], SIP['tag_200']),
        'Call-ID: %s' % SIP['call_id'],
        'CSeq: %d ACK' % SIP['cseq1'],
        'Answer-Proof: "%s"' % answer_proof_b64,
        'Content-Type: application/sdp',
        'Content-Length: %d' % len(answer),
    ]
    return _join(lines, answer)


def _late_plain_ack(answer):
    """Baseline RFC 3261 13.2.2.4 dialog ACK for a 2xx SDP offer: new
    branch, 2xx To tag, INVITE numeric CSeq, SDP answer body, no
    Authorization, no proof headers."""
    lines = [
        'ACK %s SIP/2.0' % LATE['contact'],
        'Via: SIP/2.0/TLS %s;branch=%s' % (SIP['via_host'], SIP['branch2']),
        'Max-Forwards: %d' % SIP['max_forwards'],
        'From: "%s" <%s>;tag=%s' % (SIP['from_disp'], SIP['from_uri'], SIP['from_tag']),
        'To: <%s>;tag=%s' % (SIP['to_uri'], SIP['tag_200']),
        'Call-ID: %s' % SIP['call_id'],
        'CSeq: %d ACK' % SIP['cseq1'],
        'Content-Type: application/sdp',
        'Content-Length: %d' % len(answer),
    ]
    return _join(lines, answer)


def build_late_offer_messages():
    """Return {algorithm_key: {'transaction': {...}, 'downgrade': {...}}}
    for the proposed late-offer extension (draft section 13.9)."""
    lo = build_late_offer()
    v = build_vectors()
    out = {}
    for alg in (ALG_HKDF, ALG_HMAC):
        spk = b64u(RFC7748_B_PK)
        cpk = b64u(RFC7748_A_PK)
        www = _challenge_param_list(alg, spk)
        auth = _response_param_list(alg, cpk,
                                    lo['algorithms'][alg]['invite_auth']['response'],
                                    'auth-int', username='alice')
        txn = {
            'inv': _late_offerless_invite(SIP['branch0'], SIP['cseq0'], None),
            '401': _response('401 Unauthorized', SIP['branch0'], SIP['cseq0'],
                             'INVITE', SIP['tag_401'], www_auth=www),
            'ack401': _ack(SIP['branch0'], SIP['cseq0'], SIP['tag_401'],
                           SIP['target']),
            'reinv': _late_offerless_invite(SIP['branch1'], SIP['cseq1'], auth),
            '200': _late_200(LATE['offer'],
                             lo['algorithms'][alg]['server_proof']['proof_b64url']),
            'ack200': _late_answer_ack(LATE['answer'],
                                       lo['algorithms'][alg]['client_proof']['proof_b64url']),
        }
        out[alg] = {'transaction': txn, 'downgrade': {
            'reinv': txn['reinv'],
            '200': _late_downgrade_200(LATE['offer']),
            'ack200': _late_plain_ack(LATE['answer']),
        }}
    alg = ALG_R25519
    spk = b64u(A_S)
    cpk = b64u(A_C)
    www = _challenge_param_list(alg, spk,
                                v[ALG_R25519]['server_proof']['server_response_b64url'])
    pre = ['algorithm=' + ALG_R25519, 'client-challenge="%s"' % b64u(CC)]
    auth = _response_param_list(alg, cpk,
                                lo['algorithms'][alg]['invite_auth']['response_b64url'],
                                'auth-int', username='alice')
    txn = {
        'inv': _late_offerless_invite(SIP['branch0'], SIP['cseq0'], pre),
        '401': _response('401 Unauthorized', SIP['branch0'], SIP['cseq0'],
                         'INVITE', SIP['tag_401'], www_auth=www),
        'ack401': _ack(SIP['branch0'], SIP['cseq0'], SIP['tag_401'],
                       SIP['target']),
        'reinv': _late_offerless_invite(SIP['branch1'], SIP['cseq1'], auth),
        '200': _late_200(LATE['offer'],
                         lo['algorithms'][alg]['server_proof']['proof_b64url']),
        'ack200': _late_answer_ack(LATE['answer'],
                                   lo['algorithms'][alg]['client_proof']['proof_b64url']),
    }
    out[alg] = {'transaction': txn, 'downgrade': {
        'reinv': txn['reinv'],
        '200': _late_downgrade_200(LATE['offer']),
        'ack200': _late_plain_ack(LATE['answer']),
    }}
    return out


# ===========================================================================
# Structural assertions (SIP message flow + Schnorr nonce uniqueness).
# ===========================================================================
def _parse_sip(msg):
    parts = msg.split('\r\n\r\n', 1)
    head = parts[0]
    body = parts[1].encode('latin-1') if len(parts) > 1 else b''
    info = {'start_line': parts[0].split('\r\n', 1)[0], 'method': None,
            'request_target': None, 'status': None, 'branch': None,
            'cseq_num': None, 'cseq_method': None, 'to_tag': None,
            'www_auth': False, 'authorization': False, 'contact': None,
            'supported': None, 'offer_proof': None, 'answer_proof': None,
            'content_length': None, 'body': body, 'max_forwards': None}
    start = info['start_line']
    if start.startswith('SIP/2.0'):
        m = _re.match(r'SIP/2\.0\s+(\d+)', start)
        info['status'] = m.group(1) if m else None
    else:
        m = _re.match(r'(\S+)\s+(\S+)\s+SIP/2\.0', start)
        if m:
            info['method'], info['request_target'] = m.group(1), m.group(2)
    for ln in _re.sub(r'\r\n[ \t]+', ' ', head).split('\r\n')[1:]:
        if ':' not in ln:
            continue
        k, v = ln.split(':', 1)
        k, v = k.strip().lower(), v.strip()
        if k == 'via':
            m = _re.search(r'branch=([^\s;]+)', v)
            info['branch'] = m.group(1) if m else None
        elif k == 'cseq':
            m = _re.match(r'(\d+)\s+(\S+)', v)
            if m:
                info['cseq_num'], info['cseq_method'] = int(m.group(1)), m.group(2)
        elif k == 'to':
            m = _re.search(r'tag=([^;\s]+)', v)
            info['to_tag'] = m.group(1) if m else None
        elif k == 'www-authenticate':
            info['www_auth'] = True
        elif k == 'authorization':
            info['authorization'] = True
        elif k == 'supported':
            info['supported'] = v
        elif k == 'offer-proof':
            info['offer_proof'] = v.strip('"')
        elif k == 'answer-proof':
            info['answer_proof'] = v.strip('"')
        elif k == 'contact':
            info['contact'] = v.strip('<>')
        elif k == 'content-length':
            try:
                info['content_length'] = int(v)
            except ValueError:
                pass
        elif k == 'max-forwards':
            try:
                info['max_forwards'] = int(v)
            except ValueError:
                pass
    return info


def check_sip_transaction(txn):
    """Structural assertions for the RFC 3261 authenticated-retry flow
    (section 22.2 / 8.1.3.5).  Returns (ok, problems)."""
    order = ('inv', '401', 'ack401', 'reinv', '200', 'ack200')
    if any(l not in txn for l in order):
        return False, ['transaction missing one of %s' % (order,)]
    inv, r401, a401, rein, r200, ackd = [_parse_sip(txn[l]) for l in order]
    problems = []
    if not (inv['method'] == 'INVITE' and inv['cseq_num'] == SIP['cseq0']
            and inv['branch'] == SIP['branch0'] and inv['to_tag'] is None):
        problems.append('inv: initial INVITE must have CSeq=%d, branch=%s, no To tag'
                        % (SIP['cseq0'], SIP['branch0']))
    if not (r401['status'] == '401' and r401['branch'] == inv['branch']
            and r401['cseq_num'] == inv['cseq_num'] and r401['cseq_method'] == 'INVITE'
            and r401['www_auth'] and r401['to_tag'] is not None):
        problems.append('401: must echo the INVITE Via/CSeq and carry WWW-Authenticate + To tag')
    if not (a401['method'] == 'ACK' and a401['branch'] == SIP['branch0']
            and a401['cseq_num'] == SIP['cseq0'] and a401['cseq_method'] == 'ACK'
            and a401['to_tag'] == r401['to_tag']
            and a401['request_target'] == SIP['target']):
        problems.append('ack401: non-2xx ACK must use the ORIGINAL branch, ORIGINAL numeric CSeq, the 401 To tag, and the original target')
    if not (rein['method'] == 'INVITE' and rein['branch'] == SIP['branch1']
            and rein['branch'] != inv['branch']
            and rein['cseq_num'] == SIP['cseq0'] + 1 and rein['cseq_method'] == 'INVITE'
            and rein['to_tag'] is None and rein['authorization']):
        problems.append('reinv: authenticated INVITE must use a FRESH branch, CSeq+1, no prior To tag, and Authorization')
    if not (r200['status'] == '200' and r200['branch'] == rein['branch']
            and r200['cseq_num'] == rein['cseq_num'] and r200['cseq_method'] == 'INVITE'
            and r200['to_tag'] is not None and r200['contact'] is not None
            and r200['body']):
        problems.append('200: must echo the authenticated INVITE Via/CSeq and carry a To tag, a Contact, and the SDP answer')
    if r200.get('contact') != SIP['target_contact']:
        problems.append('200: Contact must be %s' % SIP['target_contact'])
    if not (ackd['method'] == 'ACK' and ackd['branch'] == SIP['branch2']
            and ackd['branch'] != rein['branch']
            and ackd['cseq_num'] == rein['cseq_num'] and ackd['cseq_method'] == 'ACK'
            and ackd['to_tag'] == r200['to_tag']
            and ackd['request_target'] == SIP['target_contact']):
        problems.append('ack200: dialog ACK must use a NEW branch, the authenticated INVITE numeric CSeq, the 200 To tag, and target the 200 Contact')
    for name, m in zip(order, (inv, r401, a401, rein, r200, ackd)):
        if m['content_length'] is not None and m['content_length'] != len(m['body']):
            problems.append('%s: Content-Length %s != body length %d'
                            % (name, m['content_length'], len(m['body'])))
    return (not problems), problems


def check_late_offer_transaction(txn):
    """Structural assertions for the proposed late-offer flow (draft
    section 13).  Returns (ok, problems)."""
    order = ('inv', '401', 'ack401', 'reinv', '200', 'ack200')
    if any(l not in txn for l in order):
        return False, ['late-offer transaction missing one of %s' % (order,)]
    inv, r401, a401, rein, r200, ackd = [_parse_sip(txn[l]) for l in order]
    problems = []
    if not (inv['method'] == 'INVITE' and inv['cseq_num'] == SIP['cseq0']
            and inv['branch'] == SIP['branch0'] and inv['to_tag'] is None
            and not inv['body'] and LATE_OFFER_TAG in (inv['supported'] or '')):
        problems.append('inv: offerless INVITE must have CSeq=%d, branch=%s, no To tag, NO body, and Supported: %s'
                        % (SIP['cseq0'], SIP['branch0'], LATE_OFFER_TAG))
    if not (r401['status'] == '401' and r401['branch'] == inv['branch']
            and r401['cseq_num'] == inv['cseq_num'] and r401['cseq_method'] == 'INVITE'
            and r401['www_auth'] and r401['to_tag'] is not None):
        problems.append('401: must echo the INVITE Via/CSeq and carry WWW-Authenticate + To tag')
    if not (a401['method'] == 'ACK' and a401['branch'] == SIP['branch0']
            and a401['cseq_num'] == SIP['cseq0'] and a401['cseq_method'] == 'ACK'
            and a401['to_tag'] == r401['to_tag']
            and a401['request_target'] == SIP['target']):
        problems.append('ack401: non-2xx ACK must use the original branch, original numeric CSeq, the 401 To tag')
    if not (rein['method'] == 'INVITE' and rein['branch'] == SIP['branch1']
            and rein['branch'] != inv['branch']
            and rein['cseq_num'] == SIP['cseq0'] + 1 and rein['cseq_method'] == 'INVITE'
            and rein['to_tag'] is None and rein['authorization']
            and not rein['body']
            and LATE_OFFER_TAG in (rein['supported'] or '')):
        problems.append('reinv: authenticated INVITE must be offerless (NO body), use a fresh branch, CSeq+1, Authorization, and the option tag')
    if not (r200['status'] == '200' and r200['branch'] == rein['branch']
            and r200['cseq_num'] == rein['cseq_num'] and r200['cseq_method'] == 'INVITE'
            and r200['to_tag'] is not None and r200['contact'] is not None
            and r200['body']
            and LATE_OFFER_TAG in (r200['supported'] or '')
            and r200['offer_proof'] is not None):
        problems.append('200: must carry the SDP late offer, a To tag, a Contact, Supported: %s, and Offer-Proof' % LATE_OFFER_TAG)
    if r200.get('contact') != SIP['target_contact']:
        problems.append('200: Contact must be %s' % SIP['target_contact'])
    if not (ackd['method'] == 'ACK' and ackd['branch'] == SIP['branch2']
            and ackd['branch'] != rein['branch']
            and ackd['cseq_num'] == rein['cseq_num'] and ackd['cseq_method'] == 'ACK'
            and ackd['to_tag'] == r200['to_tag']
            and ackd['request_target'] == SIP['target_contact']
            and ackd['answer_proof'] is not None
            and not ackd['authorization'] and ackd['body']):
        problems.append('ack200: dialog ACK must use a NEW branch, the 2xx To tag, target the 2xx Contact, and carry Answer-Proof (no Authorization) + the SDP answer')
    for name, m in zip(order, (inv, r401, a401, rein, r200, ackd)):
        if m['content_length'] is not None and m['content_length'] != len(m['body']):
            problems.append('%s: Content-Length %s != body length %d'
                            % (name, m['content_length'], len(m['body'])))
    return (not problems), problems


def check_late_offer_crypto():
    """Client- and server-side verification tests for the proposed
    late-offer extension (draft section 13): positive Offer-Proof and
    Answer-Proof verification, plus every rejection vector.  Returns
    (ok, problems)."""
    lo = build_late_offer()
    problems = []
    for alg in (ALG_HKDF, ALG_HMAC, ALG_R25519):
        p = lo['algorithms'][alg]
        sp, cp = p['server_proof'], p['client_proof']
        # Positive (client side): the 2xx Offer-Proof must verify over the
        # exact offer and the accepted INVITE context.
        if alg == ALG_R25519:
            srv_ok = verify_late_offer_r25519(
                sp['proof_b64url'], bytes.fromhex(sp['transcript']), A_S,
                _LABELS['lo_r_srv_c'], 'T_srv', 'R_s')
            cli_ok = verify_late_offer_r25519(
                cp['proof_b64url'], bytes.fromhex(cp['transcript']), A_C,
                _LABELS['lo_r_cli_c'], 'T_cli', 'R_c')
        else:
            srv_ok = verify_late_offer_mac(bytes.fromhex(sp['proof']),
                                           bytes.fromhex(sp['key']),
                                           bytes.fromhex(sp['transcript']))
            cli_ok = verify_late_offer_mac(bytes.fromhex(cp['proof']),
                                           bytes.fromhex(cp['key']),
                                           bytes.fromhex(cp['transcript']))
        if not srv_ok:
            problems.append('%s: client-side verification of the Offer-Proof '
                            'fails (positive)' % alg)
        if not cli_ok:
            problems.append('%s: server-side verification of the Answer-Proof '
                            'fails (positive)' % alg)
    for neg in lo['negative_vectors']:
        if neg['verifies']:
            problems.append('%s %s-side negative %s: a proof verifies that must not'
                            % (neg['algorithm'], neg['side'], neg['name']))
    return (not problems), problems


def check_downgrade_transaction(txn):
    """Structural assertions for the downgrade flow (2xx without the option
    tag): the baseline RFC 3261 late offer with a plain dialog ACK carrying
    the SDP answer and NO proof headers and NO Authorization.  Returns
    (ok, problems)."""
    order = ('reinv', '200', 'ack200')
    if any(l not in txn for l in order):
        return False, ['downgrade transaction missing one of %s' % (order,)]
    rein, r200, ackd = [_parse_sip(txn[l]) for l in order]
    problems = []
    if not (rein['method'] == 'INVITE' and rein['branch'] == SIP['branch1']
            and rein['cseq_num'] == SIP['cseq0'] + 1 and rein['authorization']
            and not rein['body']
            and LATE_OFFER_TAG in (rein['supported'] or '')):
        problems.append('reinv: offerless authenticated INVITE with the option tag')
    if not (r200['status'] == '200' and r200['branch'] == rein['branch']
            and r200['cseq_num'] == rein['cseq_num'] and r200['to_tag'] is not None
            and r200['body']
            and r200['supported'] is None
            and r200['offer_proof'] is None):
        problems.append('200: downgrade 2xx must carry the SDP offer and NO option tag and NO Offer-Proof')
    if r200.get('contact') != SIP['target_contact']:
        problems.append('200: Contact must be %s' % SIP['target_contact'])
    if not (ackd['method'] == 'ACK' and ackd['branch'] == SIP['branch2']
            and ackd['cseq_num'] == rein['cseq_num'] and ackd['cseq_method'] == 'ACK'
            and ackd['to_tag'] == r200['to_tag']
            and ackd['request_target'] == SIP['target_contact']
            and ackd['body']
            and not ackd['authorization']
            and ackd['answer_proof'] is None):
        problems.append('ack200: downgrade ACK must be the plain RFC 3261 13.2.2.4 dialog ACK (SDP answer, no Authorization, no Answer-Proof)')
    for name, m in zip(order, (rein, r200, ackd)):
        if m['content_length'] is not None and m['content_length'] != len(m['body']):
            problems.append('%s: Content-Length %s != body length %d'
                            % (name, m['content_length'], len(m['body'])))
    return (not problems), problems


def check_nonce_uniqueness():
    """No two distinct transcripts signed with the same long-term key may
    reuse a nonce (a Schnorr nonce reuse leaks the secret).  Returns
    (ok, problems)."""
    v = build_vectors()
    r2 = v[ALG_R25519]
    problems = []
    client = [(vv['T_uac'], int(vv['commitment_scalar'])) for vv in r2['vectors']]
    # The proposed late-offer extension adds two more proofs under the same
    # client key (offerless-INVITE proof and Answer-Proof).
    lo = build_late_offer()['algorithms'][ALG_R25519]
    client.append((lo['invite_auth']['T_uac'],
                   int(lo['invite_auth']['commitment_scalar'])))
    client.append((lo['client_proof']['transcript'],
                   int(lo['client_proof']['commitment_scalar'])))
    # The server key signs the baseline challenge and the late-offer
    # Offer-Proof; both nonces must be unique under it as well.
    server = [(r2['server_proof']['T_srv_chal'],
               int(r2['server_proof']['commitment_scalar']))]
    server.append((lo['server_proof']['transcript'],
                   int(lo['server_proof']['commitment_scalar'])))
    for key_name, proofs in [('client (UAC)', client),
                             ('server (UAS)', server)]:
        transcripts = [t for t, _ in proofs]
        nonces = [n for _, n in proofs]
        if len(set(transcripts)) != len(transcripts):
            problems.append('%s key: duplicate transcript' % key_name)
        if len(set(nonces)) != len(nonces):
            problems.append('%s key: duplicate signing nonce across distinct transcripts' % key_name)
    return (not problems), problems


# ===========================================================================
# Header-value builders (shared by the full messages and the inline artwork).
# ===========================================================================
def _challenge_param_list(algorithm, server_pubkey_b64, server_response_b64=None,
                          qop_list=QOPL):
    p = ['realm="%s"' % REALM,
         'algorithm=%s' % algorithm,
         'nonce="%s"' % NONCE,
         'qop="%s"' % qop_list,
         'server-pubkey="%s"' % server_pubkey_b64]
    if server_response_b64 is not None:
        p.append('server-response="%s"' % server_response_b64)
    return p


def _response_param_list(algorithm, client_pubkey_b64, response, qop,
                         username=None):
    p = ['realm="%s"' % REALM,
         'algorithm=%s' % algorithm,
         'nonce="%s"' % NONCE,
         'uri="%s"' % URI,
         'qop=%s' % qop,
         'nc=%s' % NC,
         'cnonce="%s"' % CNONCE]
    if username is not None:
        p.append('username="%s"' % username)
    p.append('client-pubkey="%s"' % client_pubkey_b64)
    p.append('response="%s"' % response)
    return p


def header_display(name, scheme, params):
    """Show each parameter separately in standalone header examples."""
    return '%s: %s\n    %s' % (name, scheme, ',\n    '.join(params))


def folded_header(name, scheme, params):
    """Pack whole parameters into 72 columns, folding only at SIP LWS."""
    lines = ['%s: %s' % (name, scheme)]
    for i, param in enumerate(params):
        token = param + (',' if i + 1 < len(params) else '')
        if len(lines[-1]) + 1 + len(token) <= 72:
            lines[-1] += ' ' + token
        else:
            lines.append(' ' + token)
    return '\n'.join(lines)


# ===========================================================================
# Generated artwork for the inline (section 7/8/9) example sections.
# ===========================================================================
def build_artwork():
    """Return {section_anchor: [artwork_content, ...]} (in document order)."""
    v = build_vectors()
    hk = {c['name']: c for c in v[ALG_HKDF]['vectors']}
    hm = {c['name']: c for c in v[ALG_HMAC]['vectors']}
    msgs = build_messages()
    r2 = msgs[ALG_R25519]['transaction']
    spk_hkdf = b64u(RFC7748_B_PK)
    cpk_hkdf = b64u(RFC7748_A_PK)
    art = {
        'x25519-hkdf-challenge': [
            header_display('WWW-Authenticate', 'Digest',
                           _challenge_param_list(ALG_HKDF, spk_hkdf))],
        'x25519-hkdf-response': [
            header_display('Authorization', 'Digest',
                           _response_param_list(ALG_HKDF, cpk_hkdf,
                                                hk['auth-int-username']['response'],
                                                'auth-int', 'alice')),
            header_display('Authorization', 'Digest',
                           _response_param_list(ALG_HKDF, cpk_hkdf,
                                                hk['auth-nousername']['response'],
                                                'auth', None))],
        'x25519-hmac-challenge': [
            header_display('WWW-Authenticate', 'Digest',
                           _challenge_param_list(ALG_HMAC, spk_hkdf))],
        'x25519-hmac-response': [
            header_display('Authorization', 'Digest',
                           _response_param_list(ALG_HMAC, cpk_hkdf,
                                                hm['auth-int-username']['response'],
                                                'auth-int', 'alice')),
            header_display('Authorization', 'Digest',
                           _response_param_list(ALG_HMAC, cpk_hkdf,
                                                hm['auth-nousername']['response'],
                                                'auth', None))],
        'server-challenge-request': [r2['inv']],
        'ristretto-challenge': [r2['401']],
    }
    # Proposed late-offer extension: one full transaction per algorithm
    # plus one downgrade flow.
    late = build_late_offer_messages()
    for alg, anchor in ((ALG_HKDF, 'late-offer-example-hkdf'),
                        (ALG_HMAC, 'late-offer-example-hmac'),
                        (ALG_R25519, 'late-offer-example-r25519')):
        t = late[alg]['transaction']
        art[anchor] = [t['inv'], t['401'], t['ack401'],
                       t['reinv'], t['200'], t['ack200']]
    d = late[ALG_HKDF]['downgrade']
    art['late-offer-example-downgrade'] = [d['reinv'], d['200'], d['ack200']]
    return art


# ===========================================================================
# The full section-13 examples.
# ===========================================================================
_EXAMPLE_ALGOS = [
    (ALG_HKDF, 'example-x25519-hkdf', 'X25519-HKDF-SHA256 Transaction'),
    (ALG_HMAC, 'example-x25519-hmac', 'X25519-HMAC-SHA256 Transaction'),
    (ALG_R25519, 'example-r25519-schnorr', 'R25519-SCHNORR-SHA256 Transaction'),
]

_ALGO_INV_DESC = {
    ALG_HKDF: 'Initial INVITE with an SDP offer and no credentials.',
    ALG_HMAC: 'Initial INVITE with an SDP offer and no credentials.',
    ALG_R25519: 'Initial INVITE carrying the pre-challenge client-challenge (SDP offer).',
}
# The RFC 3261 authenticated-retry sequence (see _EXAMPLES_INTRO).
_PRIMARY_SEQ = [
    ('401', 'Challenge (401 Unauthorized).'),
    ('ack401', 'ACK for the 401: original branch, original numeric CSeq, the 401 To tag.'),
    ('reinv', 'Authenticated INVITE: fresh branch, CSeq+1, no prior To tag.'),
    ('200', 'Success (200 OK): the SDP answer and a Contact.'),
    ('ack200', 'Dialog ACK: new branch, the 200 To tag, request-target is the 200 Contact.'),
]

_EXAMPLES_INTRO = (
    'The examples below are complete SIP transactions computed from the fixed '
    'test keys and the deterministic commitment scalars in the vectors directory.  Each '
    'follows the RFC 3261 authenticated-retry flow (sections 22.2 and '
    '8.1.3.5): the UAC sends an initial INVITE, receives a 401, sends an ACK '
    'for that 401 on the original branch with the original numeric CSeq and the '
    '401 To tag, then retransmits the INVITE with the Authorization on a fresh '
    'branch with the CSeq incremented by one; the 200 OK (with the SDP answer '
    'and a Contact) and the dialog ACK (new branch, the 200 To tag, targeting '
    'the 200 Contact) complete the dialog.  Every Content-Length is the exact '
    'octet count of the entity body that follows.  A separate, clearly '
    'labelled subsection shows the alternative no-username Authorization; it is '
    'an alternative form, not a message in the transaction.')


def _paragraph(text, indent):
    return textwrap.fill('<t>' + text + '</t>', width=80,
                         initial_indent=indent, subsequent_indent=indent,
                         break_long_words=False, break_on_hyphens=False) + '\n'


def build_examples_section_xml():
    msgs = build_messages()
    parts = []
    parts.append('<section anchor="examples" numbered="true" toc="default">\n')
    parts.append('  <name>Examples</name>\n')
    parts.append(_paragraph(_EXAMPLES_INTRO, '  '))
    for algo_key, anchor, title in _EXAMPLE_ALGOS:
        txn = msgs[algo_key]['transaction']
        seq = [('inv', _ALGO_INV_DESC[algo_key])] + _PRIMARY_SEQ
        parts.append('  <section anchor="%s" numbered="true" toc="default">\n' % anchor)
        parts.append('    <name>%s</name>\n' % title)
        for label, desc in seq:
            parts.append(_paragraph(desc, '    '))
            parts.append('    <artwork type="message/http">'
                         '<![CDATA[\n%s\n]]></artwork>\n' % txn[label])
        parts.append('  </section>\n')
        parts.append('  <section anchor="%s-alt" numbered="true" toc="default">\n' % anchor)
        parts.append('    <name>%s (alternative: no username)</name>\n' % title)
        parts.append(_paragraph('Alternatively, the UAC may omit username (qop=auth, '
                     'no body).  This is an alternative Authorization value for '
                     'an authenticated INVITE in a fresh transaction; it is not '
                     'a message in the transaction above.', '    '))
        parts.append('    <artwork type="message/http">'
                     '<![CDATA[\n%s\n]]></artwork>\n' % msgs[algo_key]['alt'])
        parts.append('  </section>\n')
    parts.append('</section>')
    return ''.join(parts)


# ===========================================================================
# Surgical XML operations (no full-document re-serialization).
# ===========================================================================
import re as _re

_OPEN_RE = _re.compile(r'<section(?:\s|/?>)')
_CLOSE_RE = _re.compile(r'</section>')
_ART_RE = _re.compile(r'<artwork\b[^>]*>.*?</artwork>', _re.DOTALL)


def find_section_span(text, anchor):
    """Return (start, end) covering the <section anchor=...> ... </section>,
    or None.  Handles nested sections by counting open/close tags."""
    m = _re.search(r'<section\s[^>]*\banchor="%s"[^>]*>' % _re.escape(anchor),
                   text)
    if not m:
        return None
    start = m.start()
    depth = 0
    pos = start
    n = len(text)
    while pos < n:
        mo = _OPEN_RE.search(text, pos)
        mc = _CLOSE_RE.search(text, pos)
        if mc is None:
            return None
        if mo is not None and mo.start() < mc.start():
            depth += 1
            pos = mo.end()
        else:
            depth -= 1
            if depth == 0:
                return (start, mc.end())
            pos = mc.end()
    return None


def _artwork_block(content):
    return '<artwork type="message/http"><![CDATA[\n%s\n]]></artwork>' % content


def _strip_frame(s):
    # Remove exactly the one leading and one trailing newline that the
    # _artwork_block() wrapper adds (not any CRLF that is part of the content).
    if s.startswith('\n'):
        s = s[1:]
    if s.endswith('\n'):
        s = s[:-1]
    return s


def _artwork_content(block):
    m = _re.search(r'<!\[CDATA\[(.*?)\]\]>', block, _re.DOTALL)
    if m:
        return _strip_frame(m.group(1))
    m = _re.search(r'<artwork\b[^>]*>(.*)</artwork>', block, _re.DOTALL)
    return _strip_frame(m.group(1))


def replace_artworks_in_section(text, anchor, new_contents):
    span = find_section_span(text, anchor)
    if span is None:
        raise SystemExit('error: section %r not found' % anchor)
    s, e = span
    sect = text[s:e]
    matches = list(_ART_RE.finditer(sect))
    if len(matches) != len(new_contents):
        raise SystemExit('error: section %r has %d artworks, expected %d'
                         % (anchor, len(matches), len(new_contents)))
    for m, new in zip(reversed(matches), reversed(new_contents)):
        sect = sect[:m.start()] + _artwork_block(new) + sect[m.end():]
    return text[:s] + sect + text[e:]


def check_artworks_in_section(text, anchor, new_contents):
    """Return (ok, list_of_messages)."""
    span = find_section_span(text, anchor)
    if span is None:
        return False, ['section %r not found' % anchor]
    s, e = span
    sect = text[s:e]
    matches = list(_ART_RE.finditer(sect))
    if len(matches) != len(new_contents):
        return False, ['section %r has %d artworks, expected %d'
                       % (anchor, len(matches), len(new_contents))]
    msgs = []
    ok = True
    for i, new in enumerate(new_contents):
        cur = _artwork_content(matches[i].group(0))
        if cur != new.replace('\r\n', '\n'):
            ok = False
            msgs.append('section %r artwork %d differs' % (anchor, i))
    return ok, msgs


def replace_section(text, anchor, new_section_xml):
    span = find_section_span(text, anchor)
    if span is None:
        raise SystemExit('error: section %r not found' % anchor)
    s, e = span
    return text[:s] + new_section_xml + text[e:]


def check_examples_section(text):
    """Check every section-13 sub-section (title + artworks) matches, and that
    the primary transaction's message structure is the RFC 3261 retry flow."""
    span = find_section_span(text, 'examples')
    if span is None:
        return False, ['section "examples" not found']
    msgs = build_messages()
    ok = True
    detail = []
    for algo_key, anchor, title in _EXAMPLE_ALGOS:
        seq = [('inv', _ALGO_INV_DESC[algo_key])] + _PRIMARY_SEQ
        sub = find_section_span(text, anchor)
        if sub is None:
            ok = False
            detail.append('sub-section %r missing' % anchor)
            continue
        s, e = sub
        sect = text[s:e]
        nm = _re.search(r'<name>(.*?)</name>', sect, _re.DOTALL)
        if not nm or nm.group(1).strip() != title:
            ok = False
            detail.append('sub-section %r title mismatch' % anchor)
        matches = list(_ART_RE.finditer(sect))
        txn = msgs[algo_key]['transaction']
        if len(matches) != len(seq):
            ok = False
            detail.append('sub-section %r has %d artworks, expected %d'
                          % (anchor, len(matches), len(seq)))
            continue
        for i, (label, _desc) in enumerate(seq):
            if _artwork_content(matches[i].group(0)) != txn[label].replace('\r\n', '\n'):
                ok = False
                detail.append('sub-section %r artwork %r differs'
                              % (anchor, label))
        # structural assertions on the primary transaction (see SIP_CHECKS)
        struct_ok, struct_msgs = check_sip_transaction(
            {label: _artwork_content(matches[i].group(0)).replace('\n', '\r\n')
             for i, (label, _d) in enumerate(seq)})
        if not struct_ok:
            ok = False
            detail.extend('sub-section %r: %s' % (anchor, m) for m in struct_msgs)
        # the alternative sub-section
        alt_anchor = anchor + '-alt'
        alt_sub = find_section_span(text, alt_anchor)
        if alt_sub is None:
            ok = False
            detail.append('alternative sub-section %r missing' % alt_anchor)
            continue
        a_s, a_e = alt_sub
        alt_matches = list(_ART_RE.finditer(text[a_s:a_e]))
        if len(alt_matches) != 1:
            ok = False
            detail.append('alternative %r has %d artworks, expected 1'
                          % (alt_anchor, len(alt_matches)))
        elif _artwork_content(alt_matches[0].group(0)) != msgs[algo_key]['alt']:
            ok = False
            detail.append('alternative %r artwork differs' % alt_anchor)
    return ok, detail


# ===========================================================================
# Machine-readable fixtures.
# ===========================================================================
def _sip_context():
    return {
        'realm': REALM, 'nonce': NONCE, 'digest_uri': URI, 'qop_list': QOPL,
        'method': METHOD, 'nc': NC, 'cnonce': CNONCE,
        'body_ref': {'note': 'B2BUA reference-test auth-int entity body',
                     'hex': BODY_REF.hex(), 'len': len(BODY_REF)},
        'sdp': {'note': 'clean SDP used for the spec section-13 examples',
                'hex': SDP.hex(), 'len': len(SDP)},
        'transaction': SIP,
    }


def build_fixtures():
    """Return {relative_filename: jsonable_data} (deterministic, no
    timestamps)."""
    v = build_vectors()
    msgs = build_messages()
    return {
        'manifest.json': {
            'schema': 1,
            'generator': 'scripts/vectors.py',
            'note': ('Pure-Python generator, validated at run time against '
                     'RFC 7748 6.1, RFC 9496 A.1/A.2, and the pinned B2BUA '
                     'reference vectors (see selftest).  No local checkout, '
                     'eddsa wheel, or timestamp is used, so the output is '
                     'reproducible.'),
            'algorithms': [ALG_HKDF, ALG_HMAC, ALG_R25519],
            'keys': build_keys(),
            'sip': _sip_context(),
            'files': {
                'x25519-hkdf-sha256.json': ALG_HKDF,
                'x25519-hmac-sha256.json': ALG_HMAC,
                'r25519-schnorr-sha256.json': ALG_R25519,
                'sip-messages.json': 'section-14 full SIP transactions',
                'late-offer.json': 'proposed late-offer extension vectors (section 13)',
                'late-offer-sip-messages.json': 'proposed late-offer extension SIP transactions (section 13)',
            },
            'late_offer': {
                'status': ('proposed opt-in extension (draft section 13); '
                           'test vectors only; no implementation, '
                           'registration, or cryptographic review is claimed'),
                'option_tag': LATE_OFFER_TAG,
            },
        },
        'x25519-hkdf-sha256.json': {'algorithm': ALG_HKDF,
                                    'vectors': v[ALG_HKDF]['vectors']},
        'x25519-hmac-sha256.json': {'algorithm': ALG_HMAC,
                                    'vectors': v[ALG_HMAC]['vectors']},
        'r25519-schnorr-sha256.json': {
            'algorithm': ALG_R25519,
            'server_proof': v[ALG_R25519]['server_proof'],
            'vectors': v[ALG_R25519]['vectors'],
        },
        'sip-messages.json': {
            'transactions': {
                alg: {
                    'transaction': msgs[alg]['transaction'],
                    'alt_no_username_auth': msgs[alg]['alt'],
                }
                for alg in (ALG_HKDF, ALG_HMAC, ALG_R25519)
            },
        },
        'late-offer.json': build_late_offer(),
        'late-offer-sip-messages.json': {
            'transactions': {
                alg: {'transaction': build_late_offer_messages()[alg]['transaction'],
                      'downgrade': build_late_offer_messages()[alg]['downgrade']}
                for alg in (ALG_HKDF, ALG_HMAC, ALG_R25519)
            },
        },
    }


README_TEXT = """# SIP25519 test vectors and spec examples

These fixtures are generated by `scripts/vectors.py` (pure Python, no
dependencies, reproducible in CI).  Run:

    python3 scripts/vectors.py --emit          # (re)write these files
    python3 scripts/vectors.py --selftest      # validate the group references
    python3 scripts/vectors.py --check-fixtures
    python3 scripts/vectors.py --check <draft.xml>
    python3 scripts/vectors.py --write <draft.xml>   # controller applies this

## What is fixed (test-only)

- **X25519 keys**: RFC 7748 6.1 (alice `A`, bob `B`); `Z = RFC7748_K`.
- **Ristretto255 keys**: B2BUA reference-test seed scalars
  (bytes 1..32 and 33..64, little-endian, reduced mod L).
- **Commitment (Schnorr nonce) scalars**: fixed, distinct per signing
  transcript: `r=7` (server proof) and `r=11, 13, 17` (the three UAC proofs
  pinned by the B2BUA reference test) plus `r=19, 23` for the clean-SDP
  coverage vectors and `r=29` (offerless-INVITE proof), `r=37` (server
  Offer-Proof) and `r=31` (client Answer-Proof) for the proposed late-offer
  extension.  These are *test fixtures only*; production uses 64 random
  bytes reduced mod L.

## Files

- `manifest.json` -- keys, SIP context, index.
- `x25519-hkdf-sha256.json` / `x25519-hmac-sha256.json` -- every
  `qop in {auth, auth-int} x username in {present, absent}` vector with all
  intermediates (Z, salt, info, K, HA1, HA2, body-hash, response).
- `r25519-schnorr-sha256.json` -- the server proof and the UAC proofs, each
  with `T`, `R`, `c`, `s`, `R||s`, the transcripts, and (where the vector is a
  B2BUA reference pin) the pinned hex.
- `sip-messages.json` -- the complete section-14 SIP transactions
  (INVITE, 401, re-INVITE with a new branch, 200 OK, ACK) with real
  Max-Forwards and exact Content-Length values.
- `late-offer.json` -- vectors for the PROPOSED late-offer extension
  (draft section 13): the offerless-INVITE authentication (qop=auth-int over
  the empty body), the server `Offer-Proof` (`SIP25519-LateOffer-ServerProof-v1`
  transcript) and the client `Answer-Proof`
  (`SIP25519-LateOffer-ClientProof-v1` transcript, committing to the verified
  server proof, the exact offer, and the exact answer), with all
  intermediates, and the rejection (negative) vectors: tampered offer,
  bad/missing/reflected server proofs, tampered answer, reflected proofs,
  and the downgrade flow.  Test vectors only; no implementation,
  registration, or cryptographic review is claimed.
- `late-offer-sip-messages.json` -- the complete section-13 worked-flow SIP
  transactions per algorithm (offerless INVITE, 401, ACK, authenticated
  offerless re-INVITE, 200 OK with the SDP late offer + Offer-Proof, dialog
  ACK with the SDP answer + Answer-Proof) plus the downgrade flow (2xx
  without the option tag, plain RFC 3261 13.2.2.4 dialog ACK with the SDP
  answer).

## Independent verification

`scripts/verify_vectors.py` replays every fixture through the *production*
`sippy.Security.Sip25519` implementation plus the `eddsa` C wheel (a separate
code path from this generator) and confirms the values are byte-exact.
"""


def write_fixtures(vdir):
    if not os.path.isdir(vdir):
        os.makedirs(vdir)
    data = build_fixtures()
    for name, obj in data.items():
        path = os.path.join(vdir, name)
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(obj, fh, indent=2, sort_keys=True)
            fh.write('\n')
    readme = os.path.join(vdir, 'README.md')
    with open(readme, 'w', encoding='utf-8') as fh:
        fh.write(README_TEXT)
    return sorted(data)


def check_fixtures(vdir):
    data = build_fixtures()
    problems = []
    for name, obj in data.items():
        path = os.path.join(vdir, name)
        if not os.path.exists(path):
            problems.append('%s missing (run --emit)' % name)
            continue
        with open(path, encoding='utf-8') as fh:
            disk = json.load(fh)
        if disk != obj:
            problems.append('%s differs from recomputed value' % name)
    if problems:
        return False, problems
    return True, ['all %d fixture files match the recomputed values'
                 % len(data)]


# ===========================================================================
# XML write / check.
# ===========================================================================
def _read_xml(path):
    # Read literally so --check detects accidental CRs in artwork.
    with open(path, 'r', encoding='utf-8', newline='') as fh:
        return fh.read()


def _write_xml(path, text):
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        # XML artwork is for display. The JSON wire fixtures retain CRLF.
        fh.write(text.replace('\r\n', '\n'))


def write_xml(path):
    text = _read_xml(path)
    if '<rfc' not in text:
        raise SystemExit('error: %s does not look like the draft XML' % path)
    art = build_artwork()
    for anchor in art:
        text = replace_artworks_in_section(text, anchor, art[anchor])
    text = replace_section(text, 'examples', build_examples_section_xml())
    _write_xml(path, text)
    return sorted(art) + ['examples']


def check_xml(path):
    text = _read_xml(path)
    art = build_artwork()
    ok = True
    detail = []
    for anchor in art:
        good, msgs = check_artworks_in_section(text, anchor, art[anchor])
        if not good:
            ok = False
            detail.extend(msgs)
    good, msgs = check_examples_section(text)
    if not good:
        ok = False
        detail.extend(msgs)
    return ok, detail


# ===========================================================================
# CLI
# ===========================================================================
def main(argv=None):
    ap = argparse.ArgumentParser(
        prog='vectors.py',
        description='SIP25519 test-vector generator and spec-example '
                    '(re)writer.  Pure Python; reproducible in CI.')
    ap.add_argument('--emit', action='store_true',
                    help='(re)write the machine-readable fixtures under vectors/')
    ap.add_argument('--selftest', action='store_true',
                    help='validate the embedded group references and print the result')
    ap.add_argument('--write', metavar='XML',
                    help='replace the target section artwork and section 13 in XML')
    ap.add_argument('--check', metavar='XML',
                    help='verify the target sections in XML match the generated values')
    ap.add_argument('--check-fixtures', action='store_true',
                    help='recompute and compare the on-disk fixtures')
    ap.add_argument('--list', action='store_true',
                    help='print a short summary of the vectors')
    args = ap.parse_args(argv)

    if args.selftest:
        return 0 if selftest(verbose=True) else 1

    # Every other mode depends on the group references being correct.
    if not selftest(verbose=False):
        print('selftest FAILED; refusing to continue', file=sys.stderr)
        return 1

    if args.emit:
        names = write_fixtures(VDIR)
        print('wrote %d fixture files under %s' % (len(names) + 1, VDIR))
        for n in names:
            print('  - vectors/%s' % n)
        print('  - vectors/README.md')
        return 0

    if args.check_fixtures:
        ok, detail = check_fixtures(VDIR)
        for line in detail:
            print(('OK  ' if ok else 'FAIL') + ' ' + line)
        return 0 if ok else 1

    if args.write:
        touched = write_xml(args.write)
        print('wrote target sections into %s:' % args.write)
        for a in touched:
            print('  - %s' % a)
        return 0

    if args.check:
        ok, detail = check_xml(args.check)
        if ok:
            print('check: all target sections match the generated values.')
        else:
            print('check: MISMATCH in %s:' % args.check)
            for line in detail:
                print('  - ' + line)
        return 0 if ok else 1

    if args.list:
        v = build_vectors()
        print('algorithms: %s' % ', '.join(v))
        print('x25519 shared secret (Z): %s' % RFC7748_K.hex())
        print('r25519 server pub: %s' % A_S.hex())
        print('r25519 client pub: %s' % A_C.hex())
        for alg, obj in v.items():
            names = [c['name'] for c in obj['vectors']]
            extra = ''
            if 'server_proof' in obj:
                extra = ' ( + server proof )'
            print('%s: %s%s' % (alg, ', '.join(names), extra))
        lo = build_late_offer()
        print('late-offer (proposed, option tag %s): offerless-INVITE auth, '
              'Offer-Proof/Answer-Proof, %d negative vectors'
              % (LATE_OFFER_TAG, len(lo['negative_vectors'])))
        return 0

    ap.print_help()
    return 2


if __name__ == '__main__':
    sys.exit(main())
