#!/usr/bin/env python3
#
# Independent verification of the SIP25519 test-vector fixtures.
#
# This script replays every fixture through the *production*
# sippy.Security.Sip25519 implementation and the eddsa C wheel -- a completely
# separate code path from the pure-Python generator (scripts/vectors.py).  It
# does NOT import the generator: the independent reference values (RFC 7748
# keys, the B2BUA reference-test pins, and the Ristretto255 group order) are
# hard-coded here, and everything else is read from vectors/.
#
# It confirms:
#   * X25519-HKDF / X25519-HMAC: the shared secret Z and every response are
#     byte-exact when recomputed by the production code (and the K for each).
#   * R25519-SCHNORR: every server and UAC proof *verifies* under the
#     production C verifier (schnorr_verify); the transcript challenge
#     c = SHA-256(...) mod L and the scalar relation s = r + c*x mod L are
#     recomputed with self-contained arithmetic (which, together with the C
#     verification, implies R = r*G).
#   * the pinned B2BUA reference vectors are present and correct,
#   * no signing nonce is reused under the same long-term key for distinct
#     transcripts (a Schnorr nonce reuse would leak the secret),
#   * the section-13 SIP messages follow the RFC 3261 authenticated-retry
#     flow (branch matching, CSeq increment, To-tag propagation, ACK
#     semantics, 200 Contact + SDP answer) and every Content-Length equals the
#     true body length.
#
# It is read-only (never modifies vectors/ or the draft).  Run it with a Python
# that has the eddsa C wheel importable, pointing at the sippy checkout and the
# eddsa overlay (no machine-specific defaults -- provide the paths explicitly):
#
#   python3 scripts/verify_vectors.py --sippy <sippy-checkout> --overlay <dir-with-eddsa-wheel>
#
# or via the environment: SIP25519_SIPPY / SIP25519_EDDSA_OVERLAY.
#
import argparse
import base64
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VDIR = os.path.join(ROOT, 'vectors')

# --- Independent reference constants (NOT imported from the generator) -----
ALG_HKDF = 'X25519-HKDF-SHA256'
ALG_HMAC = 'X25519-HMAC-SHA256'
ALG_R25519 = 'R25519-SCHNORR-SHA256'

# RFC 7748 section 6.1 fixed X25519 keys (standard, well-known values).
RFC7748_A = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
RFC7748_A_PK = bytes.fromhex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
RFC7748_B = bytes.fromhex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
RFC7748_B_PK = bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
RFC7748_K = bytes.fromhex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')

# B2BUA reference-test pins (Ristretto255, LE-reduced commitment scalars).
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

# Ristretto255 group order L (for the self-contained c/s scalar arithmetic).
L = 2 ** 252 + 27742317777372353535851937790883648493


def fail(msg):
    print('FAIL:', msg, file=sys.stderr)
    return 1


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def _load(name):
    with open(os.path.join(VDIR, name), encoding='utf-8') as fh:
        return json.load(fh)


# --- SIP message parsing + RFC 3261 authenticated-retry structure ---------
def _parse(msg):
    parts = msg.split('\r\n\r\n', 1)
    body = parts[1].encode('latin-1') if len(parts) > 1 else b''
    info = {'branch': None, 'cseq_num': None, 'cseq_method': None,
            'to_tag': None, 'www_auth': False, 'authorization': False,
            'contact': None, 'clen': None, 'body': body, 'method': None,
            'status': None, 'target': None, 'mf': None}
    start = parts[0].split('\r\n', 1)[0]
    if start.startswith('SIP/2.0'):
        m = re.match(r'SIP/2\.0\s+(\d+)', start)
        info['status'] = m.group(1) if m else None
    else:
        m = re.match(r'(\S+)\s+(\S+)\s+SIP/2\.0', start)
        if m:
            info['method'], info['target'] = m.group(1), m.group(2)
    for ln in re.sub(r'\r\n[ \t]+', ' ', parts[0]).split('\r\n')[1:]:
        if ':' not in ln:
            continue
        k, v = ln.split(':', 1)
        k, v = k.strip().lower(), v.strip()
        if k == 'via':
            m = re.search(r'branch=([^\s;]+)', v)
            info['branch'] = m.group(1) if m else None
        elif k == 'cseq':
            m = re.match(r'(\d+)\s+(\S+)', v)
            if m:
                info['cseq_num'], info['cseq_method'] = int(m.group(1)), m.group(2)
        elif k == 'to':
            m = re.search(r'tag=([^;\s]+)', v)
            info['to_tag'] = m.group(1) if m else None
        elif k == 'www-authenticate':
            info['www_auth'] = True
        elif k == 'authorization':
            info['authorization'] = True
        elif k == 'contact':
            info['contact'] = v.strip('<>')
        elif k == 'content-length':
            try:
                info['clen'] = int(v)
            except ValueError:
                pass
        elif k == 'max-forwards':
            try:
                info['mf'] = int(v)
            except ValueError:
                pass
    return info


def check_sip_structure(algo, txn):
    """Assert the RFC 3261 authenticated-retry flow.  Returns [problems]."""
    order = ('inv', '401', 'ack401', 'reinv', '200', 'ack200')
    out = []
    for label in order:
        if label not in txn:
            out.append('%s: missing %r message' % (algo, label))
            return out
        p = _parse(txn[label])
        if p['clen'] is not None and p['clen'] != len(p['body']):
            out.append('%s/%s: Content-Length %s != body length %d'
                       % (algo, label, p['clen'], len(p['body'])))
    inv, r401, a401, rein, r200, ackd = [_parse(txn[l]) for l in order]
    if r401['branch'] != inv['branch']:
        out.append('%s: 401 Via branch != initial INVITE Via branch' % algo)
    if r200['branch'] != rein['branch']:
        out.append('%s: 200 Via branch != authenticated INVITE Via branch' % algo)
    if not (a401['method'] == 'ACK' and a401['branch'] == inv['branch']
            and a401['cseq_num'] == inv['cseq_num'] and a401['cseq_method'] == 'ACK'
            and a401['to_tag'] == r401['to_tag'] and a401['target'] == inv['target']):
        out.append('%s: non-2xx ACK must use the original branch, original '
                   'numeric CSeq, the 401 To tag, and the original target' % algo)
    if not (rein['method'] == 'INVITE' and rein['branch'] != inv['branch']
            and rein['cseq_num'] == inv['cseq_num'] + 1 and rein['cseq_method'] == 'INVITE'
            and rein['to_tag'] is None and rein['authorization']):
        out.append('%s: authenticated INVITE must use a fresh branch, CSeq+1, '
                   'no prior To tag, and Authorization' % algo)
    if not (r200['status'] == '200' and r200['to_tag'] and r200['contact']
            and r200['body']):
        out.append('%s: 200 must carry a To tag, a Contact, and the SDP answer' % algo)
    if not (ackd['method'] == 'ACK' and ackd['branch'] != rein['branch']
            and ackd['cseq_num'] == rein['cseq_num'] and ackd['cseq_method'] == 'ACK'
            and ackd['to_tag'] == r200['to_tag'] and ackd['target'] == r200['contact']):
        out.append('%s: dialog ACK must use a new branch, the re-INVITE numeric '
                   'CSeq, the 200 To tag, and target the 200 Contact' % algo)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog='verify_vectors.py',
        description='Independently verify the SIP25519 fixtures using the '
                    'production sippy.Security.Sip25519 code and the eddsa C '
                    'wheel (a separate code path from the generator).')
    ap.add_argument('--sippy', default=os.environ.get('SIP25519_SIPPY'),
                    help='path to the sippy checkout (the dir holding the sippy/ '
                         'package); or set SIP25519_SIPPY')
    ap.add_argument('--overlay', default=os.environ.get('SIP25519_EDDSA_OVERLAY'),
                    help='path to a dir holding the eddsa C wheel; or set '
                         'SIP25519_EDDSA_OVERLAY')
    args = ap.parse_args(argv)

    for d in filter(None, (args.overlay, args.sippy)):
        if d not in sys.path:
            sys.path.insert(0, d)

    # --- import the production code paths (no machine-specific defaults) ---
    try:
        import eddsa  # the C wheel must be importable
    except ImportError as e:
        return fail('cannot import the eddsa C wheel (%s). Run with a venv that '
                    'has it, and/or set --overlay / SIP25519_EDDSA_OVERLAY and '
                    '--sippy / SIP25519_SIPPY so it is importable.' % e)
    try:
        from sippy.Security.Sip25519 import (
            x25519_algs, x25519_hmac_algs, ristretto_schnorr as R)
    except ImportError as e:
        return fail('cannot import production sippy.Security.Sip25519 (%s). Set '
                    '--sippy / SIP25519_SIPPY to the sippy checkout so the sippy/ '
                    'package is importable.' % e)

    if not os.path.isdir(VDIR):
        return fail('vectors/ not found; run scripts/vectors.py --emit first')

    problems = []
    notes = []
    r25519 = _load('r25519-schnorr-sha256.json')
    hkdf = _load('x25519-hkdf-sha256.json')
    hmc = _load('x25519-hmac-sha256.json')
    msgs = _load('sip-messages.json')['transactions']

    # =====================================================================
    # 1. X25519-HKDF  (production recompute of Z, K, response)
    # =====================================================================
    Z = x25519_algs.compute_z(RFC7748_A, RFC7748_B_PK)
    notes.append('X25519 shared secret Z = %s (all-zero=%s)'
                 % (Z.hex(), Z == b'\x00' * 32))
    if Z == b'\x00' * 32:
        problems.append('X25519 shared secret is all-zero')
    if Z.hex() != RFC7748_K.hex():
        problems.append('X25519 Z != RFC7748 K')

    def _x25519(fx, label, fn):
        for vec in fx['vectors']:
            i = vec['inputs']
            resp = fn(Z, label, i['username'], i['realm'], i['method'],
                      i['digest_uri'], i['qop'], i['nonce'], i['nc'], i['cnonce'],
                      RFC7748_B_PK, RFC7748_A_PK, bytes.fromhex(i['body']))
            if resp != vec['response']:
                problems.append('%s %s: response mismatch' % (label, vec['name']))
            if Z.hex() != vec['shared_secret']:
                problems.append('%s %s: shared_secret mismatch' % (label, vec['name']))

    _x25519(hkdf, ALG_HKDF, x25519_algs.compute_response)
    notes.append('X25519-HKDF: %d vectors recomputed via production code'
                 % len(hkdf['vectors']))
    for vec in hkdf['vectors']:
        i = vec['inputs']
        K = x25519_algs.compute_key(Z, ALG_HKDF, i['username'], i['realm'],
                                    i['nonce'], i['cnonce'], RFC7748_B_PK,
                                    RFC7748_A_PK)
        if K.hex() != vec['K']:
            problems.append('HKDF %s: K mismatch' % vec['name'])

    # =====================================================================
    # 2. X25519-HMAC  (production recompute of K and response)
    # =====================================================================
    _x25519(hmc, ALG_HMAC, x25519_hmac_algs.compute_response)
    notes.append('X25519-HMAC: %d vectors recomputed via production code'
                 % len(hmc['vectors']))
    for vec in hmc['vectors']:
        i = vec['inputs']
        K = x25519_hmac_algs.compute_key(Z, ALG_HMAC, i['username'], i['realm'],
                                         i['nonce'], i['cnonce'], RFC7748_B_PK,
                                         RFC7748_A_PK)
        if K.hex() != vec['K']:
            problems.append('HMAC %s: K mismatch' % vec['name'])

    # =====================================================================
    # 3. R25519-SCHNORR  (production C verify + self-contained scalar math)
    # =====================================================================
    sp = r25519['server_proof']
    A_S = bytes.fromhex(sp['server_pubkey'])
    CC = bytes.fromhex(sp['inputs']['client_challenge'])
    ok, why = R.verify_server_proof(
        sp['server_response_b64url'], ALG_R25519, sp['inputs']['method'],
        sp['inputs']['digest_uri'], sp['inputs']['realm'], sp['inputs']['nonce'],
        sp['inputs']['qop_list'], A_S, CC)
    if not ok:
        problems.append('R25519 server proof did not verify: %s' % why)

    def _check_proof(vec, is_server):
        if is_server:
            raw = b64u_dec(vec['server_response_b64url'])
            ok, why = R.verify_server_proof(
                vec['server_response_b64url'], ALG_R25519, sp['inputs']['method'],
                sp['inputs']['digest_uri'], sp['inputs']['realm'],
                sp['inputs']['nonce'], sp['inputs']['qop_list'], A_S, CC)
        else:
            raw = b64u_dec(vec['response_b64url'])
            ok, why = R.verify_uac_proof(
                vec['response_b64url'], bytes.fromhex(vec['client_pubkey']),
                ALG_R25519, vec['inputs']['username'], vec['inputs']['realm'],
                vec['inputs']['nonce'], vec['inputs']['nc'], vec['inputs']['cnonce'],
                vec['inputs']['qop'], vec['inputs']['method'],
                vec['inputs']['digest_uri'], bytes.fromhex(vec['inputs']['body']),
                A_S)
        if not ok:
            problems.append('%s %s: production verify failed (%s)'
                            % ('server' if is_server else 'UAC',
                               vec.get('name'), why))
        # self-contained scalar arithmetic: c = SHA-256(challenge transcript) mod L
        # and s = r + c*x mod L.  Combined with the C verification (s*G == R + c*A)
        # this implies R = r*G without importing the generator's group law.
        R_enc = raw[:32]
        s = int.from_bytes(raw[32:], 'little')
        r = int(vec['commitment_scalar'])
        x = int.from_bytes(bytes.fromhex(vec['private_scalar']), 'little')
        c_field = 'c_s' if 'c_s' in vec else 'c_c'
        c_expected = int(vec[c_field], 16)
        ct = bytes.fromhex(vec['challenge_transcript'])
        c_re = int.from_bytes(hashlib.sha256(ct).digest(), 'little') % L
        if c_re != c_expected:
            problems.append('%s %s: challenge c mismatch (recomputed %x != %s)'
                            % ('server' if is_server else 'UAC', vec.get('name'),
                               c_re, vec[c_field]))
        if (r + c_expected * x) % L != s:
            problems.append('%s %s: s = r + c*x mod L mismatch'
                            % ('server' if is_server else 'UAC', vec.get('name')))

    _check_proof(sp, True)
    for vec in r25519['vectors']:
        _check_proof(vec, False)
    notes.append('R25519: server proof + %d UAC proofs verified (production C) '
                 'with c/s recomputed (self-contained arithmetic)'
                 % len(r25519['vectors']))

    # =====================================================================
    # 4. Pinned B2BUA reference vectors
    # =====================================================================
    if sp['server_pubkey'] != PINS['A_S']:
        problems.append('pinned A_S mismatch')
    if sp['server_response'] != PINS['SRV']:
        problems.append('pinned server proof (SRV) mismatch')
    uac_by_name = {v['name']: v for v in r25519['vectors']}
    if uac_by_name['auth-username']['response'] != PINS['UAC1']:
        problems.append('pinned UAC1 mismatch')
    if uac_by_name['auth-nousername']['response'] != PINS['UAC2']:
        problems.append('pinned UAC2 mismatch')
    if uac_by_name['auth-int-username-ref']['response'] != PINS['UAC3']:
        problems.append('pinned UAC3 mismatch')
    if sp['server_pubkey_b64url'] != 'XFWRz1KXFZAyD36fbaM8_5-j_qetB5CW9NNuppFIfzY':
        problems.append('server pubkey b64url mismatch')
    notes.append('B2BUA reference pins (A_S/SRV/UAC1/UAC2/UAC3) all match')

    # =====================================================================
    # 5. SIP message structure (RFC 3261 authenticated-retry flow)
    # =====================================================================
    for algo, flow in msgs.items():
        problems.extend(check_sip_structure(algo, flow['transaction']))
    notes.append('SIP messages: structure + Content-Length verified for %d messages'
                 % sum(len(f['transaction']) for f in msgs.values()))

    # =====================================================================
    # 6. Schnorr nonce uniqueness (no reuse under the same long-term key)
    # =====================================================================
    by_key = {}
    for vec in r25519['vectors']:
        by_key.setdefault(vec['client_pubkey'], []).append(
            (vec['T_uac'], int(vec['commitment_scalar'])))
    for kp, pairs in by_key.items():
        ts = [t for t, _ in pairs]
        ns = [n for _, n in pairs]
        if len(set(ts)) != len(ts):
            problems.append('client key %s...: duplicate transcript' % kp[:12])
        if len(set(ns)) != len(ns):
            problems.append('client key %s...: duplicate signing nonce across '
                            'distinct transcripts' % kp[:12])
    notes.append('Schnorr nonce uniqueness: no nonce reused under the same key')

    # =====================================================================
    if problems:
        print('verify_vectors: FAILED (%d problem(s))' % len(problems))
        for p in problems:
            print('  - ' + p)
        return 1
    print('verify_vectors: OK -- all fixtures are independently valid.')
    for n in notes:
        print('  * ' + n)
    return 0


if __name__ == '__main__':
    sys.exit(main())
