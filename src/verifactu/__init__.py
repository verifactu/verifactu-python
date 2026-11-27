"""Python client for the verifactu.com API."""
from .client import Client, Response, __version__
from .errors import (
    APIError,
    AuthenticationError,
    ConflictError,
    ConnectionError,
    NotFoundError,
    PermissionError,
    RateLimitError,
    ServerError,
    SignatureError,
    ValidationError,
    VerifactuError,
)
from .webhook import verify as verify_signature

__all__ = [
    "Client", "Response", "__version__", "verify_signature",
    "VerifactuError", "APIError", "AuthenticationError", "PermissionError", "NotFoundError",
    "ConflictError", "ValidationError", "RateLimitError", "ServerError", "ConnectionError",
    "SignatureError",
]
