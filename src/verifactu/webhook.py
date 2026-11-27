"""Webhook signature verification."""
import hashlib
import hmac
import json
import time

from .errors import SignatureError


def verify(body, header, secret, tolerance=300, now=None):
    """Check a ``Verifactu-Signature: t=<unix>,v1=<hex>`` header and return the parsed event.

    ``body`` is the raw request body (bytes or str), exactly as received.
    Raises ``SignatureError`` if the header is malformed, no ``v1`` matches or
    the timestamp is more than ``tolerance`` seconds from ``now``.
    """
    if not secret:
        raise SignatureError("webhook secret is missing or empty")
    raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    t = None
    candidates = []
    for part in (header or "").split(","):
        key, sep, value = part.strip().partition("=")
        if not sep:
            continue
        if key == "t":
            t = value
        elif key == "v1":
            candidates.append(value)
    if t is None or not candidates:
        raise SignatureError("malformed signature header")
    try:
        timestamp = int(t)
    except ValueError:
        raise SignatureError("malformed signature header")
    expected = hmac.new(
        secret.encode("utf-8"), t.encode("ascii") + b"." + raw, hashlib.sha256
    ).hexdigest()
    if not any(hmac.compare_digest(expected, c) for c in candidates):
        raise SignatureError("signature mismatch")
    current = time.time() if now is None else now
    if abs(current - timestamp) > tolerance:
        raise SignatureError("timestamp outside tolerance")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError:
        raise SignatureError("body is not valid JSON")
