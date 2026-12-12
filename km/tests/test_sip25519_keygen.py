#
# Tests for the offline Ristretto255 target key-ID search
# (sip25519_km.keygen) and its CLI wiring
# (sip25519-key generate --target-id), against
# documentation/sip25519-key-cli.md:
#   - the key ID is EXACTLY 8 hex digits (case-insensitive, leading
#     zeros allowed) and equals the first four RAW bytes of
#     SHA-256(canonical raw public key) -- not the public-key prefix;
#   - production search: independent per-worker CSPRNG streams (no
#     user-accessible deterministic seed), hard aggregate candidate
#     bound, no output on exhaustion, clean worker termination and
#     Ctrl-C, worker errors abort without partial output;
#   - worker count defaults to available CPUs (affinity-respecting)
#     and explicit counts are validated;
#   - TEST-ONLY deterministic seeded sequence, pinned to real 32-bit
#     IDs: a fast case whose first (and only, within its bound) match
#     is at a small ordinal (two-worker path, repeat/replay with one
#     worker) and a millionth-candidate case (opt-in via
#     SIP25519_KEYGEN_LONG=1) whose first match ordinal is proved to
#     be exactly 1,000,000 (no earlier match).
#
# No private key material is printed or committed: the pinned test
# constants are seeds and public 32-bit IDs only; expected keys are
# derived from the seeds through the deterministic sequence.
#

import glob
import hashlib
import io
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from tests.sip25519_test_support import require_ristretto

# This module is Ristretto-only; skip the whole module (before
# importing any eddsa-dependent code) when the primitives are absent.
require_ristretto()

from sip25519_km import cli, keyfile, keygen
from sip25519_km import ristretto_schnorr

# ---------------------------------------------------------------------------
# Pinned test-only seeds (secrets are derived, never committed).
#
# FAST case: with FAST_SEED the first match for FAST_TARGET in the
# seeded sequence is candidate ordinal 3, and ordinal 3 is the ONLY
# match (and there are no zero draws) within 1..FAST_BOUND.  Verified
# offline at pinning time; test_fast_proves_only_match re-checks the
# property cheaply.
#
# MILLION case: with MILLION_SEED the first match for MILLION_TARGET
# is candidate ordinal 1,000,000 (no earlier match, no zero draws in
# 1..1,000,000).  Re-verified by the opt-in long test
# (SIP25519_KEYGEN_LONG=1), which scans with limited parallelism.
# ---------------------------------------------------------------------------
FAST_SEED = b'sip25519-keygen-fast-seed-0001'
FAST_TARGET = '25c07360'
FAST_FIRST_MATCH = 3
FAST_BOUND = 10000

MILLION_SEED = b'sip25519-keygen-test-seed-0001'
MILLION_TARGET = '8f531590'
MILLION_FIRST_MATCH = 1000000

LONG_ENV = 'SIP25519_KEYGEN_LONG'


def run_cli(argv):
    """Run the CLI in-process; return (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def _id_of(secret):
    return keygen.target_id_from_public(
        ristretto_schnorr.derive_public_key(secret))


def _million_scan_chunk(chunk):
    """Million-case verification worker (module level: pool.map pickles
    by reference).  Returns (first_match_index_or_None, zero_draws) for
    the [lo, hi] index range of the pinned seeded sequence."""
    lo, hi = chunk
    first = None
    zeros = 0
    for i in range(lo, hi + 1):
        s = keygen.seeded_candidate(MILLION_SEED, i)
        if s == keygen.ZERO32:
            zeros += 1
            continue
        if _id_of(s) == MILLION_TARGET:
            first = i
            break
    return (first, zeros)


class KeygenBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix='sip25519-keygen-')

    def tearDown(self):
        for f in os.listdir(self._tmp):
            p = os.path.join(self._tmp, f)
            if os.path.islink(p) or os.path.isfile(p):
                os.unlink(p)
        os.rmdir(self._tmp)

    def path(self, name):
        return os.path.join(self._tmp, name)


class TestTargetIdDefinition(unittest.TestCase):
    """The ID is the first four RAW bytes of SHA-256 over the canonical
    raw public key -- not the public-key prefix, not any encoded form."""

    def test_first_four_raw_sha256_bytes_of_raw_pubkey(self):
        secret = b'\x01' + b'\0' * 31          # scalar 1 -> base point
        pub = ristretto_schnorr.derive_public_key(secret)
        tid = keygen.target_id_from_public(pub)
        self.assertEqual(tid, hashlib.sha256(pub).digest()[:4].hex())
        self.assertRegex(tid, r'^[0-9a-f]{8}$')
        # NOT the leading bytes of the public key itself.
        self.assertNotEqual(tid, pub[:4].hex())
        # NOT a prefix of any encoded form.
        b64 = __import__('base64').urlsafe_b64encode(pub).rstrip(b'=')
        self.assertNotEqual(tid, b64[:4].decode('ascii'))
        self.assertNotEqual(tid, pub.hex()[:8])

    def test_target_id_rejects_bad_input(self):
        for bad in (b'\0' * 31, b'\0' * 33, 'x' * 32, None, 42):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    keygen.target_id_from_public(bad)

    def test_target_id_format_rules(self):
        # exactly 8 hex digits, case-insensitive, leading zeros allowed
        for good in ('00000000', 'abcdef01', 'ABCDEF01', 'DeAdBeEf'):
            self.assertTrue(keygen.TARGET_ID_RE.match(good), good)
        for bad in ('', '123', '0123456', '012345678', '1234567g',
                    '0123 4567', '0x123456', ' 01234567'):
            self.assertFalse(keygen.TARGET_ID_RE.match(bad), bad)


class TestSeededSequence(unittest.TestCase):
    """The deterministic TEST-ONLY sequence is a pure function of
    (seed, index): reproducible, canonical, nonzero."""

    def test_sequence_is_deterministic_and_indexed(self):
        it1 = keygen.seeded_sequence(FAST_SEED)
        it2 = keygen.seeded_sequence(FAST_SEED)
        for n in range(1, 6):
            # the generator and the direct index agree, and two
            # iterators over the same seed agree
            s1 = next(it1)
            s2 = next(it2)
            self.assertEqual(s1, s2)
            self.assertEqual(s1, keygen.seeded_candidate(FAST_SEED, n))

    def test_candidates_are_canonical_nonzero(self):
        it = keygen.seeded_sequence(FAST_SEED)
        for _ in range(8):
            s = next(it)
            self.assertNotEqual(s, keygen.ZERO32)
            ristretto_schnorr.validate_secret(s)   # canonical scalar < L

    def test_different_seeds_differ(self):
        s1 = keygen.seeded_candidate(FAST_SEED, 1)
        s2 = keygen.seeded_candidate(b'other-seed', 1)
        self.assertNotEqual(s1, s2)

    def test_bad_seed_and_index_rejected(self):
        for bad_seed in (b'', None, 5):
            with self.assertRaises(ValueError):
                keygen.seeded_candidate(bad_seed, 1)
        for bad_index in (0, -1, '1'):
            with self.assertRaises(ValueError):
                keygen.seeded_candidate(FAST_SEED, bad_index)

    def test_fast_proves_only_match_within_bound(self):
        # Re-check the pinned property cheaply: in 1..FAST_BOUND the
        # ONLY match for FAST_TARGET is ordinal FAST_FIRST_MATCH and
        # there are no zero draws.
        matches = []
        zeros = 0
        for i in range(1, FAST_BOUND + 1):
            s = keygen.seeded_candidate(FAST_SEED, i)
            if s == keygen.ZERO32:
                zeros += 1
                continue
            if _id_of(s) == FAST_TARGET:
                matches.append(i)
        self.assertEqual(zeros, 0)
        self.assertEqual(matches, [FAST_FIRST_MATCH])


class TestSearchOrchestration(unittest.TestCase):
    """Fast tests of the process pool: two-worker path, replay,
    exhaustion, worker errors."""

    def test_two_worker_path_finds_pinned_key(self):
        t0 = time.perf_counter()
        secret = keygen.search(FAST_TARGET, FAST_BOUND, 2, seed=FAST_SEED)
        dt = time.perf_counter() - t0
        self.assertIsNotNone(secret)
        # the winner is the pinned candidate (the only match in-bound)
        self.assertEqual(secret,
                         keygen.seeded_candidate(FAST_SEED, FAST_FIRST_MATCH))
        self.assertEqual(_id_of(secret), FAST_TARGET)
        ristretto_schnorr.validate_secret(secret)
        self.assertLess(dt, 30.0)   # bounded job: no runaway

    def test_replay_same_seed_same_key_and_id_one_worker(self):
        # Repeat bounded generation with the same seed (one worker: no
        # scheduling nondeterminism): same key bytes and same ID.
        s1 = keygen.search(FAST_TARGET, FAST_BOUND, 1, seed=FAST_SEED)
        s2 = keygen.search(FAST_TARGET, FAST_BOUND, 1, seed=FAST_SEED)
        self.assertEqual(s1, s2)
        self.assertEqual(_id_of(s1), FAST_TARGET)
        self.assertEqual(_id_of(s1), _id_of(s2))
        # the same key encodes to the same private file bytes
        e1 = keyfile.encode_private(keyfile.KEY_TYPE_RISTRETTO255, s1)
        e2 = keyfile.encode_private(keyfile.KEY_TYPE_RISTRETTO255, s2)
        self.assertEqual(e1, e2)

    def test_exhaustion_within_bound_returns_none(self):
        # bound below the first match: the job exhausts and publishes
        # nothing (None; no file is ever written by the search itself).
        r = keygen.search(FAST_TARGET, FAST_FIRST_MATCH - 1, 2,
                          seed=FAST_SEED)
        self.assertIsNone(r)

    def test_production_mode_is_bounded_and_exhausts(self):
        # Unseeded (production) stream: a small bound exhausts quickly
        # (a real 32-bit match is effectively impossible in 20K draws).
        r = keygen.search('00000001', 20000, 4)
        self.assertIsNone(r)

    def test_worker_crash_aborts_without_output(self):
        def boom(secret):
            raise RuntimeError('synthetic worker crash')
        with mock.patch(
                'sip25519_km.ristretto_schnorr.derive_public_key',
                side_effect=boom):
            with self.assertRaises(RuntimeError) as cm:
                keygen.search(FAST_TARGET, 1000, 2, seed=FAST_SEED)
        self.assertIn('worker', str(cm.exception))

    def test_argument_validation(self):
        for bad in (('0123456', 10, 1), ('012345678', 10, 1),
                    ('1234567g', 10, 1), ('01234567', 0, 1),
                    ('01234567', -5, 1), ('01234567', 10, 0),
                    ('01234567', 10, -1)):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    keygen.search(*bad)
        # seed validation happens in the parent, before any fork
        with self.assertRaises(ValueError):
            keygen.search('01234567', 10, 1, seed=b'')
        with self.assertRaises(ValueError):
            keygen.search('01234567', 10, 1, seed='not-bytes')


class TestCliTarget(KeygenBase):
    """CLI wiring for generate --target-id (search is mocked: the
    pool behavior is covered by TestSearchOrchestration; the CLI must
    never expose a seed)."""

    def _argv(self, extra=()):
        return ['generate', '--type', 'ristretto255',
                '--out', self.path('t.key'), '--target-id', FAST_TARGET,
                '--max-candidates', str(FAST_BOUND)] + list(extra)

    def test_writes_verified_key_no_stdout(self):
        winner = keygen.seeded_candidate(FAST_SEED, FAST_FIRST_MATCH)
        with mock.patch.object(keygen, 'search',
                               return_value=winner) as m:
            code, out, err = run_cli(self._argv())
        self.assertEqual(code, 0, err)
        self.assertEqual(out, '')            # no stdout on success
        path = self.path('t.key')
        st = os.stat(path)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        with open(path, 'rb') as f:
            data = f.read()
        self.assertEqual(data.decode('ascii'),
                         keyfile.encode_private(
                             keyfile.KEY_TYPE_RISTRETTO255, winner))
        # the production CLI path: no seed was ever passed to search
        args, kwargs = m.call_args
        self.assertEqual(len(args), 3)
        self.assertEqual(args[0], FAST_TARGET)
        self.assertEqual(kwargs, {})
        # public key of the written file carries the target ID
        code, out, _ = run_cli(['public', '--private', path])
        self.assertEqual(code, 0)
        from sip25519_km.digest_ext import b64url_decode_canonical
        pub = b64url_decode_canonical(out.rstrip('\n'))
        self.assertEqual(keygen.target_id_from_public(pub), FAST_TARGET)

    def test_exhaustion_publishes_nothing(self):
        with mock.patch.object(keygen, 'search', return_value=None):
            code, out, err = run_cli(self._argv())
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertNotEqual(err, '')
        self.assertFalse(os.path.exists(self.path('t.key')))
        self.assertEqual(os.listdir(self._tmp), [])   # no staging left
        # no key material in the error message
        self.assertNotIn(keygen.seeded_candidate(FAST_SEED,
                                                 FAST_FIRST_MATCH).hex(),
                         err)

    def test_case_insensitive_target_lowercase_passed_to_search(self):
        winner = keygen.seeded_candidate(FAST_SEED, FAST_FIRST_MATCH)
        argv = ['generate', '--type', 'ristretto255',
                '--out', self.path('t.key'),
                '--target-id', FAST_TARGET.upper(),
                '--max-candidates', str(FAST_BOUND)]
        with mock.patch.object(keygen, 'search',
                               return_value=winner) as m:
            code, out, err = run_cli(argv)
        self.assertEqual(code, 0, err)
        # the CLI lowercases the (case-insensitive) target before search
        self.assertEqual(m.call_args[0][0], FAST_TARGET)

    def test_default_workers_respects_affinity(self):
        winner = keygen.seeded_candidate(FAST_SEED, FAST_FIRST_MATCH)
        with mock.patch.object(keygen, 'search',
                               return_value=winner) as m:
            code, _, _ = run_cli(self._argv())
        self.assertEqual(code, 0)
        expected = keygen.default_worker_count()
        if hasattr(os, 'sched_getaffinity'):
            try:
                expected = len(os.sched_getaffinity(0))
            except OSError:
                pass
        self.assertEqual(m.call_args[0][2], max(1, expected))

    def test_worker_count_and_bound_validation(self):
        for extra, note in (
                (('--workers', '0'), 'workers 0'),
                (('--workers', '-1'), 'workers -1'),
                (('--workers', 'abc'), 'workers non-integer'),
                (('--max-candidates', '0'), 'bound 0'),
                (('--max-candidates', '-3'), 'bound negative'),
                (('--max-candidates', 'x'), 'bound non-integer'),
                (('--target-id', '1234567'), 'id 7 digits'),
                (('--target-id', '012345678'), 'id 9 digits'),
                (('--target-id', 'GHIJKL12'), 'id non-hex'),
                (('--type', 'x25519'), 'x25519 target'),
        ):
            with self.subTest(note):
                argv = self._argv(extra)
                if extra == ('--type', 'x25519'):
                    argv = ['generate', '--type', 'x25519',
                            '--out', self.path('x.key'),
                            '--target-id', FAST_TARGET,
                            '--max-candidates', '1000']
                code, out, err = run_cli(argv)
                self.assertEqual(code, 2, (note, code, out, err))
                self.assertEqual(out, '')
                self.assertFalse(os.path.exists(self.path('t.key')))
        # target without a bound; flags without a target
        for argv in (['generate', '--type', 'ristretto255',
                      '--out', self.path('t.key'),
                      '--target-id', FAST_TARGET],
                     ['generate', '--type', 'x25519',
                      '--out', self.path('t.key'),
                      '--max-candidates', '100'],
                     ['generate', '--type', 'x25519',
                      '--out', self.path('t.key'), '--workers', '2']):
            with self.subTest(argv):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 2, (argv, code, out, err))
                self.assertEqual(out, '')

    def test_winner_recheck_rejects_bad_secrets(self):
        # A winner that fails the re-derivation check (not a canonical
        # scalar) must not be written.
        with mock.patch.object(keygen, 'search',
                               return_value=b'\xff' * 32):
            code, out, err = run_cli(self._argv())
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertNotEqual(err, '')
        self.assertFalse(os.path.exists(self.path('t.key')))
        # A canonical nonzero scalar with the WRONG id must not be
        # written either.
        wrong = keygen.seeded_candidate(FAST_SEED, 1)
        self.assertNotEqual(_id_of(wrong), FAST_TARGET)
        with mock.patch.object(keygen, 'search', return_value=wrong):
            code, out, err = run_cli(self._argv())
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertIn('re-derivation', err)
        self.assertFalse(os.path.exists(self.path('t.key')))

    def test_help_documents_target_id(self):
        code, out, _ = run_cli(['generate', '--help'])
        self.assertEqual(code, 0)
        self.assertIn('--target-id', out)
        self.assertIn('--max-candidates', out)
        self.assertIn('--workers', out)


class TestCliEndToEnd(KeygenBase):
    """Real subprocess CLI runs (production stream, no mocks)."""

    def _env(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ)
        pp = [root]
        if env.get('PYTHONPATH'):
            pp += env['PYTHONPATH'].split(os.pathsep)
        env['PYTHONPATH'] = os.pathsep.join(pp)
        return env

    @staticmethod
    def _wait_for_children(pid, n, timeout=15.0):
        """Deterministically wait until the process has spawned `n`
        children (Linux /proc <task>/children).  Returns True on
        success; False when the platform has no /proc (the test then
        falls back to a fixed wait -- SIGINT is handled correctly both
        before and after worker start, so the fallback is safe)."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            try:
                kids = []
                for t in glob.glob('/proc/%d/task/*' % pid):
                    with open(t + '/children') as f:
                        kids += f.read().split()
            except (OSError, IOError):
                return False
            if len(kids) >= n:
                return True
            time.sleep(0.05)
        return False

    def test_ctrl_c_is_clean_and_publishes_nothing(self):
        # A huge (bounded but effectively endless) production search is
        # interrupted with SIGINT: the CLI exits 130 promptly, the
        # workers terminate, and nothing is written.
        #
        # Determinism: SIGINT is sent only AFTER both workers are
        # actually running (waited for via /proc), so the signal cannot
        # race interpreter startup.  Exit is bounded (not a wall-clock
        # guarantee): the search's Ctrl-C shutdown budget is 1s
        # SIGTERM + 1s SIGKILL per worker, so 20s is generous.
        path = self.path('c.key')
        p = subprocess.Popen(
            [sys.executable, '-m', 'sip25519_km.cli',
             'generate', '--type', 'ristretto255', '--out', path,
             '--target-id', '00000001', '--max-candidates', '1000000000000',
             '--workers', '2'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=self._env())
        if not self._wait_for_children(p.pid, 2, 15.0):
            time.sleep(2.0)   # non-Linux fallback: generous fixed wait
        p.send_signal(2)   # SIGINT (Ctrl-C)
        try:
            out, err = p.communicate(timeout=20.0)
        except subprocess.TimeoutExpired:
            p.kill()
            self.fail('CLI did not exit within 20s after Ctrl-C')
        self.assertEqual(p.returncode, 130)
        self.assertEqual(out, b'')
        self.assertFalse(os.path.exists(path))
        self.assertEqual(os.listdir(self._tmp), [])   # no staging left

    def test_small_bounded_production_run_exhausts_cleanly(self):
        # Production stream with a small bound: no 32-bit match, clean
        # exhaustion, exit 1, no file, no stdout.
        path = self.path('p.key')
        t0 = time.perf_counter()
        p = subprocess.run(
            [sys.executable, '-m', 'sip25519_km.cli',
             'generate', '--type', 'ristretto255', '--out', path,
             '--target-id', '00000001', '--max-candidates', '20000',
             '--workers', '2'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=self._env(), timeout=120)
        dt = time.perf_counter() - t0
        self.assertEqual(p.returncode, 1)
        self.assertEqual(p.stdout, b'')
        self.assertNotEqual(p.stderr, b'')
        self.assertFalse(os.path.exists(path))
        self.assertLess(dt, 60.0)


@unittest.skipUnless(os.environ.get(LONG_ENV) == '1',
                     'opt-in long test: set %s=1 (millions of candidates)'
                     % LONG_ENV)
class TestMillionCase(KeygenBase):
    """Opt-in pinned millionth-candidate case.  Run with:
    SIP25519_KEYGEN_LONG=1 python -m unittest tests.test_sip25519_keygen -v
    Verification uses limited parallelism (4 workers); the replay uses
    ONE worker so scheduling cannot affect the result."""

    def _verify_first_match_ordinal(self):
        """Scan 1..1,000,000 of the seeded sequence (4 workers) and
        return (first_match_index, zero_draws).  A first match at
        1,000,000 proves NO earlier match."""
        import multiprocessing
        n = MILLION_FIRST_MATCH
        ctx = multiprocessing.get_context('fork')

        chunks = []
        c = n // 4
        for k in range(4):
            lo = 1 + k * c
            hi = (n if k == 3 else 1 + (k + 1) * c - 1)
            chunks.append((lo, hi))
        t0 = time.perf_counter()
        with ctx.Pool(4) as pool:
            res = pool.map(_million_scan_chunk, chunks)
        dt = time.perf_counter() - t0
        firsts = [r[0] for r in res if r[0] is not None]
        zeros = sum(r[1] for r in res)
        self.assertEqual(firsts, [MILLION_FIRST_MATCH],
                         'expected the first (only early) match at '
                         'ordinal %d' % MILLION_FIRST_MATCH)
        self.assertEqual(zeros, 0)
        print('\n[million-case] verification scan of 1..%d with 4 '
              'workers: %.1fs (no earlier match, no zero draws)'
              % (MILLION_FIRST_MATCH, dt))
        return dt

    def test_million_proves_no_earlier_match(self):
        self._verify_first_match_ordinal()

    def test_million_replay_same_seed_same_key_and_id(self):
        self._verify_first_match_ordinal()
        expected = keygen.seeded_candidate(MILLION_SEED, MILLION_FIRST_MATCH)
        self.assertEqual(_id_of(expected), MILLION_TARGET)
        t0 = time.perf_counter()
        s1 = keygen.search(MILLION_TARGET, MILLION_FIRST_MATCH, 1,
                           seed=MILLION_SEED)
        d1 = time.perf_counter() - t0
        self.assertEqual(s1, expected)
        t0 = time.perf_counter()
        s2 = keygen.search(MILLION_TARGET, MILLION_FIRST_MATCH, 1,
                           seed=MILLION_SEED)
        d2 = time.perf_counter() - t0
        self.assertEqual(s1, s2)                     # same key
        self.assertEqual(_id_of(s1), MILLION_TARGET)
        self.assertEqual(_id_of(s1), _id_of(s2))
        ristretto_schnorr.validate_secret(s1)
        print('\n[million-case] bounded generation (1 worker, 1,000,000 '
              'candidates): run1 %.1fs, run2 %.1fs; same key, same ID '
              '%s' % (d1, d2, MILLION_TARGET))


if __name__ == '__main__':
    unittest.main()
