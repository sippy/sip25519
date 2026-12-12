#
# Tests for sip25519_km.late_offer (draft section 13, revision-02
# digest-parameter design): shared proof generation/verification for all
# three schemes, the distinct missing/invalid statuses, and the pure
# wire helpers (parse / copy / serialize of multiple Digest parameters).
#
# Fixed test-only material (matches scripts/vectors.py): RFC 7748 6.1
# X25519 keys (Z = RFC7748_K) and the B2BUA reference-test ristretto255
# seed scalars.  These are TEST VECTORS ONLY.
#

import base64
import hashlib
import unittest

from sip25519_km.late_offer import (
    ALGOS, MISSING, INVALID, VALID, InviteContext, LateOfferError,
    compute_offer_proof, verify_offer_proof, compute_offer_proof_r25519,
    compute_answer_proof, verify_answer_proof,
    server_proof_transcript, client_proof_transcript,
    parse_digest_params, params_to_dict, extract_proof_param,
    decode_proof_value, append_proof_param, credentials_match,
    auth_info_value, OFFER_PROOF_PARAM, ANSWER_PROOF_PARAM,
    PROOF_LEN, PROTOCOL_VERSION, ROLE_SERVER_OFFER, ROLE_CLIENT_ANSWER,
)
from sip25519_km.ristretto_schnorr import (
    ALGORITHM as R25519_ALGO,
    derive_public_key as r25519_pub, make_uac_proof)
from sip25519_km.x25519_algs import ALGORITHM as HKDF_ALGO
from sip25519_km.x25519_hmac_algs import ALGORITHM as HMAC_ALGO

# --- fixed test keys (test vectors only; never production) ---
A_PRIV = bytes.fromhex(
    '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
A_PUB = bytes.fromhex(
    '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
B_PRIV = bytes.fromhex(
    '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
B_PUB = bytes.fromhex(
    'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
Z = bytes.fromhex(
    '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')

_L = 2 ** 252 + 27742317777372353535851937790883648493   # ristretto255 L
SS = (int.from_bytes(bytes(range(1, 33)), 'little') % _L).to_bytes(
    32, 'little')
CS = (int.from_bytes(bytes(range(33, 65)), 'little') % _L).to_bytes(
    32, 'little')
A_S = r25519_pub(SS)
A_C = r25519_pub(CS)

REALM = 'sip.example.net'
NONCE = 'NQ7x0vR3VnP0aK9fW6tDHA'
URI = 'sip:bob@sip.example.net'
CNONCE = '0a1b2c3d4e5f6789'
NC = '00000001'

OFFER = (b'v=0\r\no=bob 2890844526 2890844527 IN IP4 192.0.2.2\r\ns=-\r\n'
         b'c=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n'
         b'a=rtpmap:0 PCMU/8000\r\n')
ANSWER = (b'v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.1\r\ns=-\r\n'
          b'c=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n'
          b'a=rtpmap:0 PCMU/8000\r\n')

RESP = {
    HKDF_ALGO: 'c1083147478f475494a66648a94fd5f9f0bf972a'
               '305d4b2a90cc99d6ec66f5f9',
    HMAC_ALGO: '725e65a265c38deae6412b9977b1882ee353102cc4aef94b37110b36'
               'f8824b10',
}
# R25519 INVITE response (offerless, empty body, auth-int): a valid proof
# under the fixed client key; the exact value is not load-bearing for the
# late-offer tests (the context only carries it as a binding string).
RESP[R25519_ALGO] = make_uac_proof(
    CS, R25519_ALGO, 'alice', REALM, NONCE, NC, CNONCE, 'auth-int',
    'INVITE', URI, b'', A_S)

PUBKEYS = {
    HKDF_ALGO: (A_PUB, B_PUB),
    HMAC_ALGO: (A_PUB, B_PUB),
    R25519_ALGO: (A_C, A_S),
}


def b64u(data):
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b'=').decode('ascii')


def make_ctx(alg, **over):
    cpk, spk = PUBKEYS[alg]
    kw = dict(
        algorithm=alg, realm=REALM, username='alice', nonce=NONCE,
        nc=NC, cnonce=CNONCE, qop='auth-int', uri=URI,
            response=RESP[alg], client_pubkey=cpk, server_pubkey=spk,
        call_id='a84b4c76e66710@example.org', from_tag='1928301774',
        to_tag='b7d96dg', cseq='314160',
        contact='sip:bob@sip.example.net:5061;transport=TLS')
    kw.update(over)
    return InviteContext(**kw)


# ---------------------------------------------------------------------------
# Transcripts
# ---------------------------------------------------------------------------
class TestTranscripts(unittest.TestCase):

    def test_labels_and_roles_are_explicit(self):
        for algorithm in ALGOS:
            ctx = make_ctx(algorithm)
            t_srv = server_proof_transcript(ctx, OFFER)
            t_cli = client_proof_transcript(ctx, OFFER, b'\x00' * 32, ANSWER)
            self.assertTrue(t_srv.startswith(
                b'SIP25519-LateOffer-ServerProof-v1\n'))
            self.assertTrue(t_cli.startswith(
                b'SIP25519-LateOffer-ClientProof-v1\n'))
            self.assertIn('protocol-version:%d:SIP25519-LateOffer-v1\n'
                          % len(PROTOCOL_VERSION),
                          t_srv.decode('latin-1'))
            self.assertIn('role:%d:%s\n' % (len(ROLE_SERVER_OFFER),
                                            ROLE_SERVER_OFFER),
                          t_srv.decode('latin-1'))
            self.assertIn('role:%d:%s\n' % (len(ROLE_CLIENT_ANSWER),
                                            ROLE_CLIENT_ANSWER),
                          t_cli.decode('latin-1'))
            # the exactly-empty body hash is bound (auth-int over b'')
            empty = hashlib.sha256(b'').digest()
            i = t_srv.index(b'body-hash:32:')
            self.assertEqual(t_srv[i + len(b'body-hash:32:'):
                                 i + len(b'body-hash:32:') + 32], empty)
            # the client transcript commits to the verified offer proof
            # and the exact answer
            offer_proof = b'\xab' * 32
            t_cli2 = client_proof_transcript(ctx, OFFER, offer_proof, ANSWER)
            self.assertIn('offer-proof:32:', t_cli2.decode('latin-1'))
            self.assertNotIn('offer-proof', t_srv.decode('latin-1'))

    def test_offer_bytes_bind(self):
        ctx = make_ctx(HKDF_ALGO)
        t1 = server_proof_transcript(ctx, OFFER)
        t2 = server_proof_transcript(ctx, OFFER + b'0')
        self.assertNotEqual(t1, t2)

    def test_eligibility_rules(self):
        # qop=auth (auth-only) is NOT eligible: the empty body is not bound.
        with self.assertRaises(LateOfferError):
            make_ctx(HKDF_ALGO, qop='auth')
        with self.assertRaises(LateOfferError):
            make_ctx(HKDF_ALGO, qop=None)
        # unknown algorithm rejected
        with self.assertRaises(LateOfferError):
            make_ctx(HKDF_ALGO, algorithm='MD5')
        # malformed nc / cseq rejected
        with self.assertRaises(LateOfferError):
            make_ctx(HKDF_ALGO, nc='1')
        with self.assertRaises(LateOfferError):
            make_ctx(HKDF_ALGO, cseq='INVITE')

    def test_context_fingerprint_distinguishes_dialogs(self):
        c1 = make_ctx(HKDF_ALGO)
        c2 = make_ctx(HKDF_ALGO, call_id='other@example.org')
        c3 = make_ctx(HKDF_ALGO, to_tag='other-tag')
        c4 = make_ctx(HKDF_ALGO, contact='sip:evil@example:5061')
        f = {c1.fingerprint(), c2.fingerprint(), c3.fingerprint(),
             c4.fingerprint()}
        self.assertEqual(len(f), 4)


# ---------------------------------------------------------------------------
# All three schemes: positive + fail-closed negative
# ---------------------------------------------------------------------------
class TestProofs(unittest.TestCase):

    # X25519 schemes anchor the late-offer keys on the INVITE shared
    # secret Z; R25519 signs with the role's private scalar.
    OFFER_KM = {HKDF_ALGO: Z, HMAC_ALGO: Z, R25519_ALGO: SS}
    ANSWER_KM = {HKDF_ALGO: Z, HMAC_ALGO: Z, R25519_ALGO: CS}

    def _proven(self, algorithm):
        ctx = make_ctx(algorithm)
        offer_proof = compute_offer_proof(ctx, OFFER, self.OFFER_KM[algorithm])
        answer_proof = compute_answer_proof(
            ctx, OFFER, offer_proof, ANSWER, self.ANSWER_KM[algorithm])
        return ctx, offer_proof, answer_proof

    def test_positive_all_schemes(self):
        for algorithm in ALGOS:
            ctx, offer_proof, answer_proof = self._proven(algorithm)
            km = self.OFFER_KM[algorithm]
            self.assertEqual(
                verify_offer_proof(ctx, OFFER, offer_proof, km),
                (VALID, None), algorithm)
            self.assertEqual(
                verify_answer_proof(ctx, OFFER, offer_proof, ANSWER,
                                    answer_proof, self.ANSWER_KM[algorithm]),
                (VALID, None), algorithm)
            self.assertEqual(len(offer_proof),
                             len(b64u(b'x' * PROOF_LEN[algorithm])),
                             algorithm)

    def test_missing_distinct_from_invalid(self):
        for algorithm in ALGOS:
            ctx, offer_proof, _ = self._proven(algorithm)
            self.assertEqual(
                verify_offer_proof(ctx, OFFER, None,
                                   self.OFFER_KM[algorithm]),
                (MISSING, 'offer-proof absent'), algorithm)
            self.assertEqual(
                verify_answer_proof(ctx, OFFER, offer_proof, ANSWER, None,
                                    self.ANSWER_KM[algorithm]),
                (MISSING, 'answer-proof absent'), algorithm)

    def test_tampered_offer_rejected(self):
        for algorithm in ALGOS:
            ctx, offer_proof, _ = self._proven(algorithm)
            status, _ = verify_offer_proof(ctx, OFFER + b'0', offer_proof,
                                           self.OFFER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)
            status, _ = verify_offer_proof(ctx, OFFER[:-1], offer_proof,
                                           self.OFFER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)

    def test_tampered_answer_rejected(self):
        for algorithm in ALGOS:
            ctx, offer_proof, answer_proof = self._proven(algorithm)
            status, _ = verify_answer_proof(ctx, OFFER, offer_proof,
                                            ANSWER + b'0', answer_proof,
                                            self.ANSWER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)

    def test_wrong_key_rejected(self):
        # X25519: a different shared secret derives different role keys.
        for algorithm in (HKDF_ALGO, HMAC_ALGO):
            ctx, offer_proof, _ = self._proven(algorithm)
            wrong_z = b'\x11' * 32
            status, _ = verify_offer_proof(ctx, OFFER, offer_proof, wrong_z)
            self.assertEqual(status, INVALID, algorithm)
            status, _ = verify_answer_proof(
                ctx, OFFER, offer_proof, ANSWER,
                compute_answer_proof(ctx, OFFER, offer_proof, ANSWER,
                                     self.ANSWER_KM[algorithm]),
                wrong_z)
            self.assertEqual(status, INVALID, algorithm)
        # R25519: a proof under a different key cannot verify under the
        # pinned public key (the context carries the pin).
        ctx = make_ctx(R25519_ALGO)
        other_proof = compute_offer_proof_r25519(ctx, OFFER, CS)
        # the proof is valid under the pinned key A_S; flip the pinned
        # server key to a different public key: verification must fail
        # closed (a wrong key can never verify).
        other_scalar = ((int.from_bytes(CS, 'little') + 1)
                        % _L).to_bytes(32, 'little')
        ctx_wrong = make_ctx(R25519_ALGO, server_pubkey=r25519_pub(
            other_scalar))
        status, _ = verify_offer_proof(ctx_wrong, OFFER, other_proof, None)
        self.assertEqual(status, INVALID)

    def test_reflected_role_proof_rejected(self):
        for algorithm in ALGOS:
            ctx, offer_proof, answer_proof = self._proven(algorithm)
            # client answer proof reflected as the server offer proof
            status, _ = verify_offer_proof(ctx, OFFER, answer_proof,
                                           self.OFFER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)
            # server offer proof reflected as the client answer proof
            status, _ = verify_answer_proof(ctx, OFFER, offer_proof, ANSWER,
                                            offer_proof,
                                            self.ANSWER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)

    def test_foreign_dialog_rejected(self):
        for algorithm in ALGOS:
            ctx, offer_proof, _ = self._proven(algorithm)
            foreign = make_ctx(algorithm, call_id='other-call@example.org')
            status, _ = verify_offer_proof(foreign, OFFER, offer_proof,
                                           self.OFFER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)
            foreign2 = make_ctx(algorithm, to_tag='fork-b')
            status, _ = verify_offer_proof(foreign2, OFFER, offer_proof,
                                           self.OFFER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)
            # answer proof from another dialog (fork) must not verify
            answer_proof = compute_answer_proof(
                ctx, OFFER, offer_proof, ANSWER, self.ANSWER_KM[algorithm])
            status, _ = verify_answer_proof(
                make_ctx(algorithm, to_tag='fork-b'), OFFER, offer_proof,
                ANSWER, answer_proof, self.ANSWER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)

    def test_stale_credentials_rejected(self):
        # A proof anchored to the accepted INVITE context does not verify
        # if the 2xx/ACK context presents different credential values
        # (stale nc / cnonce / response from another challenge).
        for algorithm in ALGOS:
            ctx, offer_proof, _ = self._proven(algorithm)
            stale = make_ctx(algorithm, nc='00000002',
                             cnonce='1122334455667788')
            status, _ = verify_offer_proof(stale, OFFER, offer_proof,
                                           self.OFFER_KM[algorithm])
            self.assertEqual(status, INVALID, algorithm)

    def test_malformed_proof_rejected(self):
        for algorithm in ALGOS:
            ctx, _, _ = self._proven(algorithm)
            km = self.OFFER_KM[algorithm]
            for bad in ('abc', '!!!!', 'AAAA', b64u(b'\x00' * 16),
                        b64u(b'\x00' * (PROOF_LEN[algorithm] + 1)),
                        b64u(b'\x00' * PROOF_LEN[algorithm]) + '='):
                status, reason = verify_offer_proof(ctx, OFFER, bad, km)
                self.assertEqual(status, INVALID,
                                 (algorithm, bad[:8]))
                self.assertIsNotNone(reason)
            # all-zero MAC of the right length is still 'invalid'
            status, _ = verify_offer_proof(
                ctx, OFFER, b64u(b'\x00' * PROOF_LEN[algorithm]), km)
            self.assertEqual(status, INVALID, algorithm)

    def test_all_zero_shared_secret_rejected(self):
        ctx = make_ctx(HKDF_ALGO)
        with self.assertRaises(LateOfferError):
            compute_offer_proof(ctx, OFFER, b'\x00' * 32)

    def test_r25519_fresh_proofs_differ(self):
        ctx = make_ctx(R25519_ALGO)
        p1 = compute_offer_proof(ctx, OFFER, SS)
        p2 = compute_offer_proof(ctx, OFFER, SS)
        self.assertNotEqual(p1, p2)
        self.assertEqual(verify_offer_proof(ctx, OFFER, p1, None),
                         (VALID, None))
        self.assertEqual(verify_offer_proof(ctx, OFFER, p2, None),
                         (VALID, None))


# ---------------------------------------------------------------------------
# Wire helpers: parse / copy / serialize of multiple Digest parameters
# ---------------------------------------------------------------------------
INVITE_AUTH = (
    'Digest realm="%s",algorithm=%s,nonce="%s",uri="%s",qop=auth-int,'
    'nc=%s,cnonce="%s",username="alice",client-pubkey=%s,response="%s"'
    % (REALM, HKDF_ALGO, NONCE, URI, NC, CNONCE, b64u(A_PUB),
       RESP[HKDF_ALGO]))


class TestWire(unittest.TestCase):

    def test_parse_multiple_params(self):
        pairs = parse_digest_params(INVITE_AUTH)
        d = params_to_dict(pairs)
        self.assertEqual(d['realm'], REALM)
        self.assertEqual(d['algorithm'], HKDF_ALGO)
        self.assertEqual(d['username'], 'alice')
        self.assertEqual(d['nc'], NC)
        self.assertEqual(d['client-pubkey'], b64u(A_PUB))
        # wire order preserved
        self.assertEqual(pairs[0][0], 'realm')
        self.assertEqual(pairs[-1][0], 'response')

    def test_parse_rejects_malformed(self):
        for bad in ('', 'Basic realm=x', 'Digest', 'Digest =x',
                    'Digest a=1,a=2', 'Digest a=1,,b=2',
                    'Digest a="unterminated', 'Digest a="he said "hi" "',
                    'Digest a=sp ace'):
            with self.assertRaises(LateOfferError, msg=bad):
                parse_digest_params(bad)
        # scheme is case-insensitive
        self.assertTrue(parse_digest_params('digest realm="x"'))

    def test_append_offer_proof(self):
        value = auth_info_value(INVITE_AUTH, 'dGVzdA')
        d = params_to_dict(parse_digest_params(value))
        self.assertEqual(d['offer-proof'], 'dGVzdA')
        # every INVITE credential is preserved unmodified
        for (n, v) in params_to_dict(parse_digest_params(INVITE_AUTH)).items():
            self.assertEqual(d[n], v, n)
        # duplicate proof param rejected (never emit a duplicate)
        with self.assertRaises(LateOfferError):
            append_proof_param(value, OFFER_PROOF_PARAM, 'dGVzdA')
        # canonical b64url only
        with self.assertRaises(Exception):
            auth_info_value(INVITE_AUTH, 'not base64!!!')

    def test_ack_authorization_with_answer_proof(self):
        ack_value = append_proof_param(INVITE_AUTH, ANSWER_PROOF_PARAM,
                                       'dGVzdA')
        ok, reason = credentials_match(INVITE_AUTH, ack_value)
        self.assertTrue(ok, reason)

    def test_credentials_match_negative(self):
        ok, reason = credentials_match(INVITE_AUTH,
                                       answer_proof_ack(INVITE_AUTH,
                                                        'dGVzdA'))
        self.assertTrue(ok, reason)
        # stale nc
        stale = INVITE_AUTH.replace('nc=00000001,', 'nc=00000002,')
        ok, _ = credentials_match(
            INVITE_AUTH, answer_proof_ack(stale, 'dGVzdA'))
        self.assertFalse(ok)
        # stale response
        bad = INVITE_AUTH.replace(RESP[HKDF_ALGO], '0' * 64)
        ok, _ = credentials_match(
            INVITE_AUTH, answer_proof_ack(bad, 'dGVzdA'))
        self.assertFalse(ok)
        # missing credential (no client-pubkey)
        nocpk = INVITE_AUTH.replace(
            ',client-pubkey=%s' % b64u(A_PUB), '')
        ok, _ = credentials_match(
            INVITE_AUTH, answer_proof_ack(nocpk, 'dGVzdA'))
        self.assertFalse(ok)
        # missing answer-proof
        ok, reason = credentials_match(INVITE_AUTH, INVITE_AUTH)
        self.assertFalse(ok)
        self.assertIn('answer-proof', reason)
        # offer-proof in Authorization is rejected
        ok, reason = credentials_match(
            INVITE_AUTH,
            append_proof_param(
                append_proof_param(INVITE_AUTH, OFFER_PROOF_PARAM,
                                   'dGVzdA'),
                ANSWER_PROOF_PARAM, 'dGVzdA'))
        self.assertFalse(ok)
        # unexpected extra parameter
        extra = append_proof_ack_extra(INVITE_AUTH)
        ok, _ = credentials_match(INVITE_AUTH, extra)
        self.assertFalse(ok)
        # duplicate answer-proof
        with self.assertRaises(LateOfferError):
            append_proof_param(
                answer_proof_ack(INVITE_AUTH, 'dGVzdA'),
                ANSWER_PROOF_PARAM, 'dGVzdA')

    def test_extract_and_decode_proof(self):
        p32 = b64u(b'\x01' * 32)
        p64 = b64u(b'\x01' * 64)
        value = auth_info_value(INVITE_AUTH, p64)
        pairs = parse_digest_params(value)
        self.assertEqual(extract_proof_param(pairs, OFFER_PROOF_PARAM),
                         p64)
        self.assertIsNone(extract_proof_param(pairs, ANSWER_PROOF_PARAM))
        self.assertEqual(len(decode_proof_value(p32, OFFER_PROOF_PARAM,
                                                HKDF_ALGO)), 32)
        self.assertEqual(len(decode_proof_value(p64, ANSWER_PROOF_PARAM,
                                                R25519_ALGO)), 64)
        # wrong length for the algorithm -> fail closed
        with self.assertRaises(Exception):
            decode_proof_value(p32, OFFER_PROOF_PARAM, R25519_ALGO)
        with self.assertRaises(Exception):
            decode_proof_value(p64, ANSWER_PROOF_PARAM, HKDF_ALGO)
        # non-canonical (padded) value rejected
        with self.assertRaises(Exception):
            decode_proof_value(b64u(b'\x01' * 32) + '=', OFFER_PROOF_PARAM,
                               HKDF_ALGO)


def answer_proof_ack(invite_auth, answer_b64):
    return append_proof_param(invite_auth, ANSWER_PROOF_PARAM, answer_b64)


def append_proof_ack_extra(invite_auth):
    value = answer_proof_ack(invite_auth, 'dGVzdA')
    return value + ',opaque="zzz"'


if __name__ == '__main__':
    unittest.main()
