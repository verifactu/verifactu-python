"""Webhook signature verification."""
import hashlib
import hmac
import json
import re
import time

from .errors import SignatureError


def verify(body, header, secret, tolerance=300, now=None):
    """Check a ``Verifactu-Signature: t=<unix>,v1=<hex>`` header and return the parsed event.

    ``body`` is the raw request body (bytes or str), exactly as received.
    Raises ``SignatureError`` if the header is malformed, no ``v1`` matches or
    the timestamp is more than ``tolerance`` seconds from ``now``.
    """
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        raise SignatureError("webhook secret is missing or empty")
    raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    if not isinstance(header, str):
        raise SignatureError("malformed signature header")
    t = None
    candidates = []
    for part in header.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep:
            continue
        if key == "t":
            t = value
        elif key == "v1":
            candidates.append(value)
    if t is None or not candidates:
        raise SignatureError("malformed signature header")
    if not re.fullmatch(r"[0-9]{1,15}", t):
        raise SignatureError("malformed signature header")
    timestamp = int(t)
    expected = hmac.new(bytes(secret), t.encode("ascii") + b"." + raw, hashlib.sha256).hexdigest()
    candidates = [c for c in candidates if re.fullmatch(r"[0-9a-fA-F]{64}", c)]
    if not any(hmac.compare_digest(expected, c.lower()) for c in candidates):
        raise SignatureError("signature mismatch")
    current = time.time() if now is None else now
    if abs(current - timestamp) > tolerance:
        raise SignatureError("timestamp outside tolerance")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError:
        raise SignatureError("body is not valid JSON")
