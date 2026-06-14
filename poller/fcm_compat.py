"""Make GoogleFindMyTools' vendored FCM client tolerate unpadded base64url.

The problem
-----------
Find Hub location replies arrive over FCM. GFMT's vendored
``Auth/firebase_messaging/fcmpushclient.py`` decrypts each inbound push in
``_decrypt_raw_data`` by base64url-decoding four values::

    crypto_key = urlsafe_b64decode(crypto_key_str.encode("ascii"))              # message  dh=
    salt       = urlsafe_b64decode(salt_str.encode("ascii"))                    # message  salt=
    der_data   = urlsafe_b64decode(der_data_str.encode("ascii") + b"========")  # our key  (padded)
    secret     = urlsafe_b64decode(secret_str.encode("ascii") + b"========")    # our key  (padded)

The two *stored-key* decodes defensively append ``=`` padding; the two
*message-derived* decodes (``crypto_key_str`` / ``salt_str``) do not. WebPush
emits those base64url values WITHOUT padding, so whenever their length isn't a
multiple of 4 Python's ``urlsafe_b64decode`` raises ``binascii.Error: Incorrect
padding``. The FCM listen loop treats any exception as fatal ("Unknown error:
..., shutting down FcmPushClient"), so a single such message — often one FCM
replays right after connect — tears the whole receiver down before our location
replies arrive, and the poll returns 0 fixes.

The fix
-------
Replace the module-global ``urlsafe_b64decode`` in that module with a wrapper
that normalizes padding (strip any trailing ``=``, then re-pad to a multiple of
4) before delegating to the real decoder. That's exactly what upstream already
does for the two stored-key values; we just extend it to all four. No GFMT
files are modified.
"""

from __future__ import annotations

import logging
import sys

logger = logging.getLogger(__name__)

_PATCHED = False

# GFMT puts its checkout root on sys.path, so the module is importable as
# ``Auth.firebase_messaging.fcmpushclient`` (its __name__ at runtime). The bare
# ``firebase_messaging.fcmpushclient`` is a fallback for layout changes.
_CANDIDATE_MODULES = (
    "Auth.firebase_messaging.fcmpushclient",
    "firebase_messaging.fcmpushclient",
)


def _find_fcm_module():
    """Locate the vendored fcmpushclient module, importing it if needed."""
    # Already imported (e.g. GFMT's FcmReceiver pulled it in first)?
    for name, mod in list(sys.modules.items()):
        if mod is None:
            continue
        if (name == "fcmpushclient" or name.endswith(".fcmpushclient")) and hasattr(
            mod, "urlsafe_b64decode"
        ):
            return mod
    # Otherwise import it by a known name; sys.modules caches it for GFMT.
    for name in _CANDIDATE_MODULES:
        try:
            __import__(name, fromlist=["urlsafe_b64decode"])
        except Exception:  # noqa: BLE001 — any import failure: try the next name.
            continue
        mod = sys.modules.get(name)
        if mod is not None and hasattr(mod, "urlsafe_b64decode"):
            return mod
    return None


def apply_fcm_b64_padding_patch() -> bool:
    """Patch the vendored FCM client's base64 decode to tolerate missing padding.

    Idempotent; safe to call repeatedly. Returns True if the patch is in place,
    False if the module couldn't be found (in which case GFMT is left untouched
    and an undecodable push can still shut the receiver down).
    """
    global _PATCHED
    if _PATCHED:
        return True

    mod = _find_fcm_module()
    if mod is None:
        logger.warning(
            "Could not locate the vendored firebase_messaging FCM client to patch "
            "its base64 decoding; a malformed push may still shut the receiver down."
        )
        return False

    orig = mod.urlsafe_b64decode

    def _padding_tolerant(s):
        # Callers pass bytes (some already append b"========"). Normalize by
        # dropping any existing padding, then adding exactly what's needed.
        if isinstance(s, str):
            s = s.encode("ascii")
        s = bytes(s).rstrip(b"=")
        s += b"=" * (-len(s) % 4)
        return orig(s)

    mod.urlsafe_b64decode = _padding_tolerant
    _PATCHED = True
    logger.info(
        "Patched %s.urlsafe_b64decode to tolerate unpadded base64url "
        "(prevents 'Incorrect padding' from shutting down the FCM receiver).",
        mod.__name__,
    )
    return True
