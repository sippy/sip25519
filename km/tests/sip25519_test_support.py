#
# Ristretto255 availability gate for the sip25519-km test suite.
#
# STRICT: sip25519-km pins eddsa==1.0.0 (py-eddsa), which provides the
# Ristretto255 Schnorr primitives (schnorr_prove / schnorr_verify /
# scalar_reduce_wide / ristretto255_*).  If the installed eddsa does
# not, that is a broken dependency environment and the suite must FAIL
# -- a silent skip would hide it.  (There is no supported runtime
# without Ristretto255 support: it is a hard, pinned requirement.)
#

import unittest

try:
    import eddsa
    RISTRETTO_AVAILABLE = hasattr(eddsa, 'schnorr_prove')
    _REASON = None if RISTRETTO_AVAILABLE else (
        'installed eddsa lacks Ristretto255 Schnorr support '
        '(expected: the pinned eddsa==1.0.0 provides it)')
except ImportError:
    RISTRETTO_AVAILABLE = False
    _REASON = 'eddsa module not installed (sip25519-km requires the ' \
              'pinned eddsa==1.0.0)'


def _require_ristretto():
    """Fail (never skip) when Ristretto255 support is unavailable."""
    if not RISTRETTO_AVAILABLE:
        raise RuntimeError(
            'strict Ristretto255 gate failed: %s' % _REASON)


def require_ristretto():
    """Call at module level before importing Ristretto-dependent code.

    A missing Ristretto255 environment is a hard failure, not a skip:
    the unittest loader turns the RuntimeError into a module error."""
    _require_ristretto()


def strictUnlessRistretto(test_item):
    """Strict decorator: runs the test only in a valid environment.

    Unlike unittest.skipUnless this NEVER silently skips: an
    environment without the Ristretto255 primitives fails the test at
    decoration time."""
    _require_ristretto()
    return test_item


# Compatibility alias for the pre-strict name (behavior is strict now).
skipUnlessRistretto = strictUnlessRistretto
