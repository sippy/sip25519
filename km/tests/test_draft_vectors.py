#
# Verify the draft's machine-readable test vectors (vectors/*.json)
# against the INSTALLED sip25519_km package.
#
# Scope (kept honest):
#   - X25519-HKDF-SHA256, X25519-HMAC-SHA256 and R25519-SCHNORR-SHA256
#     are the supported primitives: every fixture value is recomputed
#     with the installed package and must match exactly.
#   - The late-offer fixtures (draft section 13) are REFERENCE vectors
#     for a PROPOSED, not-yet-reviewed extension: sip25519_km does NOT
#     implement the late-offer protocol.  The checks below only
#     re-verify the reference data with supported primitives (Transcript
#     framing, HKDF/HMAC-SHA256 response math, Schnorr verification of
#     the stored proofs) and assert the stored HMAC relations -- they do
#     not claim any late-offer implementation.
#
# The test refuses to run against checkout source: it must exercise the
# installed distribution (site-packages), so a stale checkout can never
# silently replace the artifact under test.  When the repository's
# vectors/ data is not present (sdist-only context) the test skips --
# CI always runs it from the checkout.

import base64
import hashlib
import hmac
import json
import os
import unittest

import sip25519_km
from sip25519_km import transcript as _transcript_mod
from sip25519_km import x25519_algs as X
from sip25519_km import x25519_hmac_algs as H

HERE = os.path.dirname(os.path.abspath(__file__))
# the directory the tests were copied from (km/ in the checkout, or the
# extracted sdist root); the package under test must NOT resolve into it
TEST_TREE_ROOT = os.path.dirname(HERE)
VECTORS = os.path.join(os.path.dirname(TEST_TREE_ROOT), 'vectors')

# Fixed test-only inputs, as documented in scripts/vectors.py:
# RFC 7748 6.1 (client = alice, server = bob).
RFC7748_A = bytes.fromhex(
    '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
RFC7748_A_PK = bytes.fromhex(
    '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
RFC7748_B = bytes.fromhex(
    '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
RFC7748_B_PK = bytes.fromhex(
    'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')

# Ristretto255 reference-test seed scalars (bytes 1..32 / 33..64,
# reduced mod L, little-endian) -- the vector generator's fixed inputs.
_L = (1 << 252) + 27742317777372353535851937790883648493
SS = (int.from_bytes(bytes(range(1, 33)), 'little') % _L).to_bytes(32, 'little')
CS = (int.from_bytes(bytes(range(33, 65)), 'little') % _L).to_bytes(32, 'little')

# Fixed challenge context (scripts/vectors.py constants).
REALM = 'sip.example.net'
NONCE = 'NQ7x0vR3VnP0aK9fW6tDHA'
USERNAME = 'alice'
METHOD = 'INVITE'
DIGEST_URI = 'sip:bob@sip.example.net'


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def _parse_transcript(raw):
    """Parse the draft section-5 framing:
    label 0x0A (name 0x3A len 0x3A value[0x0A])*  -> (label, [(name, value)])

    Field values are binary and may themselves contain 0x3A / 0x0A, so the
    parser is length-driven, not line-driven."""
    i = raw.index(b'\n')
    label = raw[:i]
    i += 1
    fields = []
    n = len(raw)
    while i < n:
        j = raw.index(b':', i)
        nm = raw[i:j]
        j += 1
        k = raw.index(b':', j)
        ln = int(raw[j:k])
        k += 1
        value = raw[k:k + ln]
        if len(value) < ln or raw[k + ln] != 0x0A:
            raise ValueError('malformed transcript field %r' % nm)
        fields.append((nm.decode('ascii'), value))
        i = k + ln + 1
    return label, fields


class TestInstalledPackage(unittest.TestCase):
    def test_vectors_exercise_installed_wheel_not_checkout(self):
        pkg = os.path.dirname(sip25519_km.__file__)
        self.assertFalse(
            pkg == TEST_TREE_ROOT or
            pkg.startswith(TEST_TREE_ROOT + os.sep),
            'sip25519_km resolved into the test tree (%s); the vector '
            'checks must run against the installed distribution' % pkg)
        self.assertIn('site-packages', pkg)


@unittest.skipUnless(
    os.path.isdir(VECTORS),
    'draft vectors/ data not present (sdist-only context); CI runs '
    'this from the checkout')
class TestX25519Vectors(unittest.TestCase):
    """Recompute every X25519-* fixture with the installed package."""

    def _check_shared_secret(self, v):
        # the X25519 shared secret is scheme-independent
        z = X.compute_z(RFC7748_A, RFC7748_B_PK)
        self.assertEqual(
            base64.urlsafe_b64encode(z).rstrip(b'=').decode(),
            v['shared_secret_b64url'])

    def test_x25519_hkdf_sha256(self):
        with open(os.path.join(VECTORS, 'x25519-hkdf-sha256.json')) as f:
            data = json.load(f)
        self.assertEqual(data['algorithm'], 'X25519-HKDF-SHA256')
        self.assertGreater(len(data['vectors']), 0)
        for v in data['vectors']:
            with self.subTest(name=v['name']):
                inp = v['inputs']
                username = '' if inp.get('username_absent') else inp['username']
                # the fixture 'body' field is the hex of the exact
                # transmitted entity-body octets
                body = bytes.fromhex(inp['body']) if inp['body'] else b''
                self._check_shared_secret(v)
                z = X.compute_z(RFC7748_A, RFC7748_B_PK)
                self.assertEqual(
                    X.compute_key(z, 'X25519-HKDF-SHA256', username,
                                  inp['realm'], inp['nonce'], inp['cnonce'],
                                  RFC7748_B_PK, RFC7748_A_PK).hex(), v['K'])
                self.assertEqual(
                    X._ha1(z, 'X25519-HKDF-SHA256', username, inp['realm'],
                           inp['nonce'], inp['cnonce'], RFC7748_B_PK,
                           RFC7748_A_PK).hex(), v['HA1'])
                self.assertEqual(
                    X._ha2(inp['method'], inp['digest_uri'], inp['qop'],
                           body).hex(), v['HA2'])
                self.assertEqual(
                    X.compute_response(z, 'X25519-HKDF-SHA256', username,
                                       inp['realm'], inp['method'],
                                       inp['digest_uri'], inp['qop'],
                                       inp['nonce'], inp['nc'], inp['cnonce'],
                                       RFC7748_B_PK, RFC7748_A_PK, body),
                    v['response'])

    def test_x25519_hmac_sha256(self):
        with open(os.path.join(VECTORS, 'x25519-hmac-sha256.json')) as f:
            data = json.load(f)
        self.assertEqual(data['algorithm'], 'X25519-HMAC-SHA256')
        self.assertGreater(len(data['vectors']), 0)
        for v in data['vectors']:
            with self.subTest(name=v['name']):
                inp = v['inputs']
                username = '' if inp.get('username_absent') else inp['username']
                body = bytes.fromhex(inp['body']) if inp['body'] else b''
                self._check_shared_secret(v)
                z = X.compute_z(RFC7748_A, RFC7748_B_PK)
                self.assertEqual(
                    H.compute_key(z, 'X25519-HMAC-SHA256', username,
                                  inp['realm'], inp['nonce'], inp['cnonce'],
                                  RFC7748_B_PK, RFC7748_A_PK).hex(), v['K'])
                self.assertEqual(
                    H.compute_response(z, 'X25519-HMAC-SHA256', username,
                                       inp['realm'], inp['method'],
                                       inp['digest_uri'], inp['qop'],
                                       inp['nonce'], inp['nc'], inp['cnonce'],
                                       RFC7748_B_PK, RFC7748_A_PK, body),
                    v['response'])
                # the exact response transcript is stored in the fixture
                resp_t = _transcript_mod.Transcript(H.T.resp_label, [
                    (H.T.resp_fields[0], _transcript_mod.encode_string_field(username)),
                    (H.T.resp_fields[1], _transcript_mod.encode_string_field(inp['realm'])),
                    (H.T.resp_fields[2], _transcript_mod.encode_string_field(inp['nonce'])),
                    (H.T.resp_fields[3], _transcript_mod.encode_string_field(inp['nc'])),
                    (H.T.resp_fields[4], _transcript_mod.encode_string_field(inp['cnonce'])),
                    (H.T.resp_fields[5], _transcript_mod.encode_string_field(inp['qop'])),
                    (H.T.resp_fields[6], _transcript_mod.encode_string_field(inp['method'])),
                    (H.T.resp_fields[7], _transcript_mod.encode_string_field(inp['digest_uri'])),
                    (H.T.resp_fields[8], _transcript_mod.body_hash(inp['qop'], body)),
                    (H.T.resp_fields[9], RFC7748_B_PK),
                    (H.T.resp_fields[10], RFC7748_A_PK)]).to_bytes()
                self.assertEqual(resp_t.hex(), v['transcript'])


@unittest.skipUnless(
    os.path.isdir(VECTORS),
    'draft vectors/ data not present (sdist-only context); CI runs '
    'this from the checkout')
class TestR25519Vectors(unittest.TestCase):
    """Verify every R25519 proof with the installed package's verifier."""

    @classmethod
    def setUpClass(cls):
        from sip25519_km import ristretto_schnorr as R
        cls.R = R
        with open(os.path.join(VECTORS, 'r25519-schnorr-sha256.json')) as f:
            cls.data = json.load(f)
        cls.server_pubkey = bytes.fromhex(cls.data['server_proof']['server_pubkey'])
        # reference fixed inputs (see scripts/vectors.py)
        cls.A_S = R.derive_public_key(SS)
        cls.A_C = R.derive_public_key(CS)

    def test_fixed_reference_keys(self):
        self.assertEqual(self.A_S.hex(),
                         self.data['server_proof']['server_pubkey'])

    def test_server_proof(self):
        sp = self.data['server_proof']
        inp = sp['inputs']
        ok, reason = self.R.verify_server_proof(
            sp['server_response_b64url'], self.data['algorithm'],
            inp['method'], inp['digest_uri'], inp['realm'], inp['nonce'],
            inp['qop_list'], self.server_pubkey,
            bytes.fromhex(inp['client_challenge']))
        self.assertTrue(ok, reason)
        # transcript reconstruction with the supported framing
        t = bytes.fromhex(sp['T_srv_chal'])
        ct = bytes.fromhex(sp['challenge_transcript'])
        R_c = bytes.fromhex(sp['R_s'])
        rebuilt = self.R._encode_challenge(
            t, self.R.T.srv_c_label, 'T_srv_chal', 'R_s', R_c)
        self.assertEqual(rebuilt, ct)

    def test_uac_vectors(self):
        for v in self.data['vectors']:
            with self.subTest(name=v['name']):
                inp = v['inputs']
                username = '' if inp.get('username_absent') else inp['username']
                # the fixture 'body' field is the hex of the exact
                # transmitted entity-body octets
                body = bytes.fromhex(inp['body']) if inp['body'] else b''
                client_pubkey = bytes.fromhex(v['client_pubkey'])
                self.assertEqual(client_pubkey, self.A_C)
                ok, reason = self.R.verify_uac_proof(
                    v['response_b64url'], client_pubkey,
                    self.data['algorithm'], username, inp['realm'],
                    inp['nonce'], inp['nc'], inp['cnonce'], inp['qop'],
                    inp['method'], inp['digest_uri'], body, self.server_pubkey)
                self.assertTrue(ok, reason)
                t = bytes.fromhex(v['T_uac'])
                ct = bytes.fromhex(v['challenge_transcript'])
                R_c = bytes.fromhex(v['R_c'])
                rebuilt = self.R._encode_challenge(
                    t, self.R.T.uac_c_label, 'T_uac', 'R_c', R_c)
                self.assertEqual(rebuilt, ct)


@unittest.skipUnless(
    os.path.isdir(VECTORS),
    'draft vectors/ data not present (sdist-only context); CI runs '
    'this from the checkout')
class TestLateOfferReferenceVectors(unittest.TestCase):
    """REFERENCE checks for the proposed late-offer extension (draft 13).

    sip25519_km does NOT implement the late-offer protocol; these checks
    re-verify the stored reference data with supported primitives only:
    Transcript framing, the X25519 response math, and Schnorr
    verification of the stored proofs (plus the stored HMAC relations
    for the X25519 offer/answer proofs).
    """

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(VECTORS, 'late-offer.json')) as f:
            cls.data = json.load(f)

    def test_note_disclaims_implementation(self):
        note = self.data['note']
        self.assertIn('test vectors only', note)
        self.assertIn('not yet subject to cryptographic review, '
                      'implementation, or IETF registration', note)

    def _check_r25519_proof(self, proof, pubkey, name):
        from sip25519_km import ristretto_schnorr as R
        from eddsa import schnorr_verify
        from functools import partial
        label_c, fields = _parse_transcript(
            bytes.fromhex(proof['challenge_transcript']))
        fmap = dict(fields)
        t = bytes.fromhex(proof['transcript'])
        R_val = bytes.fromhex(proof['R_c' if 'R_c' in proof else 'R_s'])
        # identify the (T, R) fields by their values, not their order
        t_name = next(nm for nm, val in fmap.items() if val == t)
        r_name = next(nm for nm, val in fmap.items() if val == R_val)
        self.assertEqual(set(fmap), {t_name, r_name},
                         name + ': -c transcript field names')
        # the stored -c transcript must be the supported framing of (T, R)
        rebuilt = R._encode_challenge(t, label_c, t_name, r_name, R_val)
        self.assertEqual(
            rebuilt.hex(), proof['challenge_transcript'],
            name + ': -c transcript framing')
        raw = b64u_dec(proof['proof_b64url'])
        self.assertEqual(len(raw), 64)
        ok = schnorr_verify(
            pubkey, raw,
            partial(R._encode_challenge, t, label_c, t_name, r_name))
        self.assertTrue(ok, name + ': stored Schnorr proof did not verify')

    def test_r25519_offer_answer_reference_proofs(self):
        from sip25519_km import ristretto_schnorr as R
        algo = self.data['algorithms']['R25519-SCHNORR-SHA256']
        A_S = R.derive_public_key(SS)
        A_C = R.derive_public_key(CS)
        self._check_r25519_proof(algo['server_proof'], A_S, 'server-offer')
        self._check_r25519_proof(algo['client_proof'], A_C, 'client-answer')

    def test_x25519_invite_auth_reference(self):
        # The offerless-INVITE authentication (qop=auth-int, empty body)
        # is ordinary X25519 response math: recompute it.
        ctx = self.data['context']
        inv = ctx['invite']
        for algo_name, mod in (('X25519-HKDF-SHA256', X),
                               ('X25519-HMAC-SHA256', H)):
            with self.subTest(algo_name):
                ia = self.data['algorithms'][algo_name]['invite_auth']
                z = X.compute_z(RFC7748_A, RFC7748_B_PK)
                mod = X if algo_name == 'X25519-HKDF-SHA256' else H
                self.assertEqual(
                    mod.compute_key(z, algo_name, USERNAME, REALM, NONCE,
                                    inv['cnonce'], RFC7748_B_PK,
                                    RFC7748_A_PK).hex(),
                    ia['K'])
                if algo_name == 'X25519-HKDF-SHA256':
                    self.assertEqual(
                        X._ha1(z, algo_name, USERNAME, REALM, NONCE,
                               inv['cnonce'], RFC7748_B_PK,
                               RFC7748_A_PK).hex(),
                        ia['HA1'])
                    self.assertEqual(
                        X._ha2(METHOD, DIGEST_URI, inv['qop'], b'').hex(),
                        ia['HA2'])
                self.assertEqual(
                    mod.compute_response(z, algo_name, USERNAME, REALM, METHOD,
                                         DIGEST_URI, inv['qop'], NONCE,
                                         inv['nc'], inv['cnonce'],
                                         RFC7748_B_PK, RFC7748_A_PK,
                                         b''),
                    ia['response'])

    def test_x25519_offer_answer_hmac_reference(self):
        # Stored relation: proof == HMAC-SHA256(role_key, transcript).
        # The role-key DERIVATION belongs to the proposed extension (not
        # implemented here); the vector stores the key, so only the
        # HMAC relation is re-verified.
        for algo_name in ('X25519-HKDF-SHA256', 'X25519-HMAC-SHA256'):
            for side in ('server_proof', 'client_proof'):
                with self.subTest(algo=algo_name, side=side):
                    p = self.data['algorithms'][algo_name][side]
                    key = bytes.fromhex(p['key'])
                    t = bytes.fromhex(p['transcript'])
                    self.assertEqual(
                        hmac.new(key, t, hashlib.sha256).hexdigest(),
                        p['proof'], side)

    def test_negative_vectors_are_reject_only(self):
        self.assertGreater(len(self.data['negative_vectors']), 0)
        for nv in self.data['negative_vectors']:
            with self.subTest(name=nv.get('name')):
                self.assertEqual(nv['expected'], 'reject')
                self.assertFalse(nv['verifies'])
                self.assertTrue(nv['mutation'])


if __name__ == '__main__':
    unittest.main()
