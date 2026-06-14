"""Make GoogleFindMyTools' vendored FCM client survive odd inbound pushes.

Two runtime robustness patches against GFMT's vendored
``Auth/firebase_messaging/fcmpushclient.py`` (same monkeypatch approach as
``chrome_compat``); no GFMT files are modified.

1. Padding-tolerant base64
   ------------------------
   ``_decrypt_raw_data`` base64url-decodes the inbound push ``crypto-key`` (dh)
   and ``encryption`` (salt) with ``urlsafe_b64decode`` but, unlike the
   stored-key decodes, never pads them. WebPush emits those values WITHOUT
   padding, so a length not divisible by 4 raises ``binascii.Error: Incorrect
   padding``. We wrap that module's ``urlsafe_b64decode`` to normalize padding
   (strip any trailing ``=``, re-pad to a multiple of 4) — exactly what upstream
   already does for the two stored-key values.

2. Per-message error isolation (the important one)
   ------------------------------------------------
   The listen loop treats ANY exception while handling a message as fatal
   ("Unknown error: ..., shutting down FcmPushClient"), and ``_handle_data_message``
   leaves the decrypt unguarded (only the notification callback is wrapped). So a
   single undecryptable or unexpected push — often one FCM replays right at
   connect, before our location requests even go out — tears the whole receiver
   down, and the poll returns 0 fixes (e.g. "Incorrect padding", then "Invalid EC
   key" once padding is fixed). We wrap ``FcmPushClient._handle_data_message`` so a
   failure on one message is logged and skipped (the caller still acks it),
   keeping the receiver alive for the real location replies.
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


def _patch_b64_padding(mod) -> bool:
    """Make the module's ``urlsafe_b64decode`` tolerate missing padding."""
    if getattr(mod.urlsafe_b64decode, "_tagtrail_wrapped", False):
        return True
    orig = mod.urlsafe_b64decode

    def _padding_tolerant(s):
        # Callers pass bytes (some already append b"========"). Normalize by
        # dropping any existing padding, then adding exactly what's needed.
        if isinstance(s, str):
            s = s.encode("ascii")
        s = bytes(s).rstrip(b"=")
        s += b"=" * (-len(s) % 4)
        return orig(s)

    _padding_tolerant._tagtrail_wrapped = True
    mod.urlsafe_b64decode = _padding_tolerant
    return True


def _patch_resilient_data_message_handler(mod) -> bool:
    """Stop one bad push from shutting the whole receiver down."""
    cls = getattr(mod, "FcmPushClient", None)
    if cls is None or not hasattr(cls, "_handle_data_message"):
        return False
    orig = cls._handle_data_message
    if getattr(orig, "_tagtrail_wrapped", False):
        return True

    def _safe_handle_data_message(self, msg):
        try:
            return orig(self, msg)
        except Exception as e:  # noqa: BLE001
            # A single undecryptable/unexpected message must NOT be fatal. Log and
            # skip; the listen loop keeps running so real location replies arrive.
            logger.warning(
                "Skipping one FCM message that failed to decode (%s: %s); "
                "the receiver stays up so real location replies still arrive.",
                type(e).__name__,
                e,
            )
            return None

    _safe_handle_data_message._tagtrail_wrapped = True
    cls._handle_data_message = _safe_handle_data_message
    return True


def apply_fcm_compat_patches() -> bool:
    """Apply both FCM robustness patches.

    Idempotent; safe to call repeatedly. Returns True if the vendored module was
    found and patched, False otherwise (in which case GFMT is left untouched and
    an odd push can still shut the receiver down).
    """
    global _PATCHED
    if _PATCHED:
        return True

    mod = _find_fcm_module()
    if mod is None:
        logger.warning(
            "Could not locate the vendored firebase_messaging FCM client to "
            "harden it; an odd push may still shut the receiver down."
        )
        return False

    padded = _patch_b64_padding(mod)
    isolated = _patch_resilient_data_message_handler(mod)
    _PATCHED = True
    logger.info(
        "Hardened %s: base64-padding-tolerant=%s, per-message-error-isolation=%s "
        "(one bad push no longer shuts down the FCM receiver).",
        mod.__name__,
        padded,
        isolated,
    )
    return True
