"""Error types raised by the client."""
import json


class VerifactuError(Exception):
    """Base class of every error raised by this package."""


class ConnectionError(VerifactuError):  # noqa: A001 - intentional, scoped to this package
    """The request failed at the network level after the last retry."""


class SignatureError(VerifactuError):
    """A webhook signature is malformed, wrong or out of tolerance."""


class APIError(VerifactuError):
    """A non-2xx response. Carries the Problem JSON fields and the raw body."""

    def __init__(self, status, body="", headers=None):
        self.status = status
        self.body = body
        headers = headers or {}
        data = {}
        try:
            parsed = json.loads(body) if body else {}
            if isinstance(parsed, dict):
                data = parsed
        except ValueError:
            pass
        self.data = data
        self.code = _s(data.get("code"))
        self.title = _s(data.get("title"))
        self.detail = _s(data.get("detail"))
        errors = data.get("errors")
        self.errors = errors if isinstance(errors, list) else []
        instance = _s(data.get("instance"))
        self.request_id = headers.get("x-request-id") or instance.rsplit("/", 1)[-1]
        self.retry_after = parse_retry_after(headers.get("retry-after"))
        super().__init__(
            "%s %s %s" % (status, self.code, self.detail or self.title)
        )


class AuthenticationError(APIError):
    """401."""


class PermissionError(APIError):  # noqa: A001
    """403."""


class NotFoundError(APIError):
    """404."""


class ConflictError(APIError):
    """409."""


class ValidationError(APIError):
    """400 and 422."""


class RateLimitError(APIError):
    """429."""


class ServerError(APIError):
    """5xx."""


def _s(value):
    return value if isinstance(value, str) else ""


def parse_retry_after(value):
    """Seconds from a Retry-After header (delta-seconds only), or None."""
    if value is None:
        return None
    try:
        seconds = float(str(value).strip())
    except ValueError:
        return None
    return seconds if seconds >= 0 else None


def error_for(status, body, headers):
    cls = {
        400: ValidationError,
        401: AuthenticationError,
        403: PermissionError,
        404: NotFoundError,
        409: ConflictError,
        422: ValidationError,
        429: RateLimitError,
    }.get(status)
    if cls is None:
        cls = ServerError if status >= 500 else APIError
    return cls(status, body, headers)
