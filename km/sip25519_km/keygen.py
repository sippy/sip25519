#
# Offline Ristretto255 target key-ID search (sip25519_km.cli
# `generate --target-id`).  See documentation/sip25519-key-cli.md.
#
# Target key ID
# -------------
# A target key ID is EXACTLY 8 hex digits (case-insensitive; leading
# zeros allowed).  It is the first four RAW bytes of SHA-256 over the
# canonical raw public key (the 32-octet Ristretto255 encoding) --
# NOT the leading bytes of the public key itself, and not of any
# encoded (base64url/hex) form.
#
# The ID is a lookup/metadata hint for operators (a 32-bit tag on the
# 32-octet public key).  It is NOT an authentication factor: the
# protocol authenticates the full 32-octet public key; an 8-digit ID
# collision is neither impossible nor security-relevant.
#
# Search model (production)
# -------------------------
# One search runs a pool of CPU PROCESSES (fork context).  The default
# worker count is the number of available CPUs, respecting the process
# CPU affinity (os.sched_getaffinity) when the platform provides it.
# Each worker draws candidates INDEPENDENTLY from its own OS CSPRNG
# stream: 64 octets from secrets.token_bytes, reduced with
# scalar_reduce_wide; a zero reduction is rejected and redrawn WITHOUT
# consuming budget (probability 2^-252).  There is NO user-accessible
# deterministic seed: the CLI never takes one.
#
# A hard AGGREGATE budget (max candidates across all workers) bounds
# every job.  On exhaustion the search returns None and publishes
# nothing (no output file, no staging).  Workers terminate cleanly on
# match, exhaustion, worker error, and Ctrl-C (SIGINT); a worker crash
# is reported to the parent as a non-zero exit code and aborts the
# search without partial output.
#
# Test-only deterministic sequence
# --------------------------------
# search() also accepts a private `seed` (bytes) that the test suite
# uses to make a bounded job fully reproducible: candidates then come
# from the seeded sequence, where candidate n (1-based ORDINAL) is the
# scalar drawn at index n:
#
#     h  = SHA-256(seed || I64BE(n))
#     s  = scalar_reduce_wide(h || SHA-256(h))      (64-octet draw)
#
# Candidate ordinal == index: a draw that reduces to zero (probability
# 2^-252) is a BURNED candidate (it cannot match any target and is
# never written).  Workers in seeded mode take non-overlapping index
# ranges from a shared cursor, so a bounded job examines exactly the
# first `budget` candidates of the sequence and, for a fixed seed,
# always returns the same winning key.  The production entry point
# (cli.main) never passes a seed, so no deterministic mode is
# reachable from the CLI.
#
# Secret safety
# ------------
# The winning secret is returned to the caller as bytes; it is never
# printed, logged, or included in any error message.  The CLI
# re-derives and re-checks the winner (canonical nonzero scalar, public
# key derivation, ID match) BEFORE the normal atomic no-clobber 0600
# keyfile write.
#

import hashlib
import multiprocessing
import os
import re
import secrets
import sys
import time

from eddsa import scalar_reduce_wide

ZERO32 = b'\0' * 32

# Exactly 8 hex digits; case-insensitive (validated before lowercasing).
TARGET_ID_RE = re.compile(r'^[0-9a-fA-F]{8}$')

# Candidates per budget acquisition: small enough for fair scheduling
# and prompt stop after a match, large enough to make the shared-budget
# lock a negligible cost (~6K acquisitions per million candidates).
_BATCH = 256

# Parent polling interval while workers run.
_POLL_S = 0.01


def target_id_from_public(public_key):
    """The 8-hex-digit key ID of a 32-octet canonical public key.

    First four RAW bytes of SHA-256 over the canonical raw public key
    (lowercase hex).  Raises ValueError on wrong input type/length.
    """
    if not isinstance(public_key, (bytes, bytearray)) or \
            len(public_key) != 32:
        raise ValueError('public key must be exactly 32 octets')
    return hashlib.sha256(bytes(public_key)).digest()[:4].hex()


def _fresh_secrets():
    """Production candidate stream: independent OS CSPRNG draws.

    Yields canonical nonzero scalars; a zero reduction is redrawn and
    does NOT consume budget."""
    while True:
        scalar = scalar_reduce_wide(secrets.token_bytes(64))
        if scalar != ZERO32:
            yield scalar


def _check_seed(seed):
    if not isinstance(seed, (bytes, bytearray)) or not seed:
        raise ValueError('seed must be non-empty bytes')
    return bytes(seed)


def seeded_candidate(seed, index):
    """The 32-octet scalar drawn at 1-based index `index` of the
    deterministic TEST-ONLY sequence for `seed` (possibly ZERO32, a
    burned candidate, with probability 2^-252).

        h  = SHA-256(seed || I64BE(index))
        s  = scalar_reduce_wide(h || SHA-256(h))
    """
    seed = _check_seed(seed)
    if not isinstance(index, int) or index < 1:
        raise ValueError('sequence index must be a positive integer')
    h = hashlib.sha256(seed + index.to_bytes(8, 'big')).digest()
    return scalar_reduce_wide(h + hashlib.sha256(h).digest())


def seeded_sequence(seed):
    """Deterministic TEST-ONLY candidate sequence (for tests): yields
    the nonzero scalars of seeded_candidate(seed, n) for n = 1, 2,
    ...  (zero draws are skipped; see seeded_candidate).  The CLI
    never uses it."""
    seed = _check_seed(seed)
    index = 1
    while True:
        scalar = seeded_candidate(seed, index)
        index += 1
        if scalar != ZERO32:
            yield scalar


def default_worker_count():
    """Default worker count: available CPUs, respecting CPU affinity.

    Uses os.sched_getaffinity (Linux) when available so an operator's
    CPU pinning (taskset/cgroup) is honored; falls back to
    os.cpu_count().  Always at least 1."""
    n = None
    if hasattr(os, 'sched_getaffinity'):
        try:
            n = len(os.sched_getaffinity(0))
        except OSError:
            n = None
    if not n:
        n = os.cpu_count()
    if not n:
        n = 1
    return max(1, n)


def _search_worker(budget, cursor, lock, stop, win_lock, out, target,
                   seed):
    """Worker entry point (runs in a forked child).

    Any worker failure aborts with a non-zero exit code and NO
    traceback (keeps the operator's terminal clean and avoids leaking
    context into logs); the parent interprets a non-zero exit code as
    a clean search failure with no partial output."""
    try:
        _worker_loop(budget, cursor, lock, stop, win_lock, out, target,
                     seed)
    except BaseException as e:
        if isinstance(e, SystemExit):
            raise
        sys.exit(3)


def _worker_loop(budget, cursor, lock, stop, win_lock, out, target,
                 seed):
    """Worker body (runs in a forked child).

    Production (seed is None): draws candidates from its own
    INDEPENDENT OS CSPRNG stream (a zero reduction is redrawn without
    consuming budget).  Test-only seeded mode: takes non-overlapping
    index ranges from the shared cursor and evaluates
    seeded_candidate(seed, index) for each index (a zero draw is
    burned: it cannot match and is never written).

    Each candidate's public key is derived and its 8-hex-digit ID
    checked against the target.  On the first match the worker
    atomically claims the win (win_lock + stop event), publishes the
    secret on `out`, and exits.  Any exception propagates to
    _search_worker, which exits non-zero.
    """
    from sip25519_km import ristretto_schnorr
    stream = _fresh_secrets() if seed is None else None
    while True:
        if stop.is_set():
            return
        with lock:
            if stop.is_set() or budget.value <= 0:
                return
            take = min(_BATCH, budget.value)
            budget.value -= take
            start = 0
            if seed is not None:
                start = cursor.value
                cursor.value += take
        if stream is not None:
            for _ in range(take):
                if stop.is_set():
                    return
                secret = next(stream)
                if target_id_from_public(
                        ristretto_schnorr.derive_public_key(secret)) == target:
                    with win_lock:
                        if stop.is_set():
                            return
                        out.put(secret)
                        stop.set()
                    return
        else:
            for index in range(start, start + take):
                if stop.is_set():
                    return
                secret = seeded_candidate(seed, index)
                if secret == ZERO32:
                    continue   # burned candidate: never matches
                if target_id_from_public(
                        ristretto_schnorr.derive_public_key(secret)) == target:
                    with win_lock:
                        if stop.is_set():
                            return
                        out.put(secret)
                        stop.set()
                    return


def search(target_id, max_candidates, workers, seed = None):
    """Search for a Ristretto255 key whose ID equals target_id.

    target_id: exactly 8 hex digits (case-insensitive).
    max_candidates: hard AGGREGATE candidate bound (>= 1): the total
        number of candidates tested across ALL workers never exceeds
        this.  On exhaustion the search returns None (nothing is
        published).
    workers: worker process count (>= 1).
    seed: TEST-ONLY.  None (the CLI default): each worker uses an
        independent OS CSPRNG stream -- no user-accessible
        deterministic seed.  Non-None bytes: candidates come from the
        deterministic seeded sequence (candidate n =
        seeded_candidate(seed, n)); workers partition the index range
        from a shared cursor, so a bounded job examines exactly the
        first `max_candidates` candidates and is fully reproducible
        (used by the test suite).

    Returns the winning 32-octet canonical nonzero scalar, or None on
    exhaustion.  Raises ValueError on bad arguments and RuntimeError
    if a worker crashes.  On KeyboardInterrupt the workers are
    terminated and the exception re-raised (clean Ctrl-C).  The winner
    is NOT re-checked here; the caller (CLI) must re-derive and
    verify it before writing any file.
    """
    if not isinstance(target_id, str) or not TARGET_ID_RE.match(target_id):
        raise ValueError('target ID must be exactly 8 hex digits')
    target = target_id.lower()
    if not isinstance(max_candidates, int) or max_candidates < 1:
        raise ValueError('max candidates must be a positive integer')
    if not isinstance(workers, int) or workers < 1:
        raise ValueError('worker count must be a positive integer')
    if seed is not None:
        # Validate the seed up front (raises ValueError in the parent,
        # not in a forked child).
        seed = _check_seed(seed)
        seeded_candidate(seed, 1)

    ctx = multiprocessing.get_context('fork')
    budget = ctx.Value('q', max_candidates)
    cursor = ctx.Value('q', 1)   # next seeded-sequence index to hand out
    stop = ctx.Event()
    lock = ctx.Lock()
    win_lock = ctx.Lock()
    out = ctx.Queue()
    procs = []

    # Bounded Ctrl-C shutdown: SIGTERM first, then SIGKILL.  The
    # per-worker budget is 1s + 1s so the whole job cannot take more
    # than ~2*workers seconds to die even on a heavily loaded host
    # (the CLI contract is a prompt Ctrl-C, exit 130, nothing written;
    # no wall-clock guarantee is promised under extreme load).
    _TERM_J = 1.0
    _KILL_J = 1.0

    def _terminate_all():
        for p in procs:
            if p.is_alive():
                p.terminate()
        for p in procs:
            p.join(timeout=_TERM_J)
            if p.is_alive():
                p.kill()
                p.join(timeout=_KILL_J)

    try:
        for i in range(workers):
            p = ctx.Process(target=_search_worker,
                            args=(budget, cursor, lock, stop, win_lock,
                                  out, target, seed),
                            name='sip25519-keygen-worker-%d' % i)
            p.daemon = False
            p.start()
            procs.append(p)
        while True:
            if stop.is_set():
                # The winner already published on `out` inside the win
                # lock; collect it, then terminate the rest.
                secret = out.get()
                _terminate_all()
                return secret
            alive = False
            for p in procs:
                p.join(timeout=0)
                if p.is_alive():
                    alive = True
            if not alive:
                for p in procs:
                    if p.exitcode not in (0, None):
                        raise RuntimeError(
                            'key search worker %s failed (exit code %s)'
                            % (p.name, p.exitcode))
                return None   # exhausted the aggregate budget
            time.sleep(_POLL_S)
    except KeyboardInterrupt:
        _terminate_all()
        raise
    finally:
        for p in procs:
            if p.is_alive():
                p.terminate()
                p.join(timeout=2.0)
        out.close()
