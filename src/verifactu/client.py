"""Thin client for the verifactu.com API."""
import http.client
import json
import os
import random
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from . import errors
from .errors import APIConnectionError, APIError, ConflictError, VerifactuError, error_for

__version__ = "0.1.0"

DEFAULT_BASE_URL = "https://api.verifactu.com"
RETRY_STATUSES = (429, 503)
IN_PROGRESS_CODE = "vf.idempotency.in_progress"
MAX_RETRY_AFTER = 60.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The API never redirects: a 3xx is an error, so the key cannot go to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


class Response:
    """Metadata of the last response: ``status``, ``headers`` (lower-case keys),
    ``request_id`` and ``replayed`` (``Idempotent-Replayed: true``)."""

    def __init__(self, status, headers):
        self.status = status
        self.headers = headers
        self.request_id = headers.get("x-request-id")
        self.replayed = headers.get("idempotent-replayed", "").lower() == "true"


class Client:
    """``Client(api_key=None, base_url=..., timeout=30, max_retries=2)``.

    The key defaults to the ``VERIFACTU_API_KEY`` environment variable. Methods
    return the parsed JSON of the response (``dict``). ``last_response`` holds
    the ``Response`` metadata of the most recent call.
    """

    def __init__(self, api_key=None, base_url=None, timeout=30, max_retries=2):
        self._api_key = api_key or os.environ.get("VERIFACTU_API_KEY")
        if not self._api_key:
            raise VerifactuError("no API key: pass api_key or set VERIFACTU_API_KEY")
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.last_response = None
        self._sleep = time.sleep

    def __repr__(self):
        return "<verifactu.Client base_url=%r>" % self.base_url

    # issuers
    def create_issuer(self, body, idempotency_key=None):
        return self._request("POST", "/v1/issuers", body=body, idempotency_key=idempotency_key)

    def list_issuers(self, nif=None, cursor=None, limit=None):
        return self._request("GET", "/v1/issuers", dict(nif=nif, cursor=cursor, limit=limit))

    def iter_issuers(self, **params):
        return self._iterate(self.list_issuers, params)

    def get_issuer(self, issuer_id):
        return self._request("GET", "/v1/issuers/" + _p(issuer_id))

    def update_issuer(self, issuer_id, body):
        return self._request("PATCH", "/v1/issuers/" + _p(issuer_id), body=body)

    # records
    def create_records(self, issuer_id, body, idempotency_key=None):
        return self._request(
            "POST", "/v1/issuers/%s/records" % _p(issuer_id), body=body,
            idempotency_key=idempotency_key,
        )

    def list_records(self, issuer_id, cursor=None, limit=None, **filters):
        """Filters: invoice_number, issue_date, status, reference, from, to.
        Since ``from`` is a Python keyword, pass it as ``**{"from": ...}`` or ``from_``."""
        if "from_" in filters:
            filters["from"] = filters.pop("from_")
        params = dict(filters, cursor=cursor, limit=limit)
        return self._request("GET", "/v1/issuers/%s/records" % _p(issuer_id), params)

    def iter_records(self, issuer_id, **params):
        return self._iterate(lambda **kw: self.list_records(issuer_id, **kw), params)

    def get_record(self, record_id):
        return self._request("GET", "/v1/records/" + _p(record_id))

    # webhooks
    def create_webhook(self, body, idempotency_key=None):
        return self._request("POST", "/v1/webhooks", body=body, idempotency_key=idempotency_key)

    def list_webhooks(self, cursor=None, limit=None):
        return self._request("GET", "/v1/webhooks", dict(cursor=cursor, limit=limit))

    def iter_webhooks(self, **params):
        return self._iterate(self.list_webhooks, params)

    def delete_webhook(self, webhook_id):
        return self._request("DELETE", "/v1/webhooks/" + _p(webhook_id))

    def list_deliveries(self, webhook_id, cursor=None, limit=None):
        return self._request(
            "GET", "/v1/webhooks/%s/deliveries" % _p(webhook_id), dict(cursor=cursor, limit=limit)
        )

    def iter_deliveries(self, webhook_id, **params):
        return self._iterate(lambda **kw: self.list_deliveries(webhook_id, **kw), params)

    def redeliver(self, delivery_id, idempotency_key=None):
        return self._request(
            "POST", "/v1/webhooks/deliveries/%s/redeliver" % _p(delivery_id),
            idempotency_key=idempotency_key,
        )

    # usage
    def get_usage(self, from_, to=None, **params):
        """``from_`` and ``to`` are dates (``YYYY-MM-DD``); extra query params pass through."""
        return self._request("GET", "/v1/usage", dict(params, to=to, **{"from": from_}))

    # internals
    @staticmethod
    def _iterate(fetch, params):
        params = dict(params)
        while True:
            page = fetch(**params)
            for item in page.get("data") or []:
                yield item
            nxt = page.get("next")
            if not nxt:
                return
            params["cursor"] = nxt

    def _request(self, method, path, params=None, body=None, idempotency_key=None):
        url = self.base_url + path
        query = {k: v for k, v in (params or {}).items() if v is not None}
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = {
            "Authorization": "Bearer " + self._api_key,
            "Accept": "application/json",
            "User-Agent": "verifactu-python/" + __version__,
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if method == "POST":
            headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())

        attempt = 0
        while True:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            retry_after = None
            try:
                with _OPENER.open(req, timeout=self.timeout) as resp:
                    return self._finish(resp.status, _headers(resp.headers), resp.read())
            except urllib.error.HTTPError as e:
                hdrs = _headers(e.headers)
                raw = e.read().decode("utf-8", "replace")
                self.last_response = Response(e.code, hdrs)
                err = error_for(e.code, raw, hdrs)
                retryable = e.code in RETRY_STATUSES or (
                    isinstance(err, ConflictError) and err.code == IN_PROGRESS_CODE
                )
                if not retryable or attempt >= self.max_retries:
                    raise err
                retry_after = errors.parse_retry_after(hdrs.get("retry-after"))
            except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
                if attempt >= self.max_retries:
                    raise APIConnectionError("%s %s failed: %s" % (method, url, e)) from e
            self._sleep(_delay(attempt, retry_after))
            attempt += 1

    def _finish(self, status, hdrs, raw):
        self.last_response = Response(status, hdrs)
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            raise APIError(status, raw.decode("utf-8", "replace"), hdrs)


def _p(value):
    """Percent-encode an id as one path segment; reject ids that are unsafe or empty."""
    s = value if isinstance(value, str) else None
    if s is None or s in ("", ".", ".."):
        raise ValueError("invalid id for a URL path: %r" % (value,))
    return urllib.parse.quote(s, safe="")


def _headers(msg):
    return {k.lower(): v for k, v in msg.items()}


def _delay(attempt, retry_after):
    if retry_after is not None:
        return min(retry_after, MAX_RETRY_AFTER)
    return 0.5 * (2 ** attempt) * (0.5 + random.random() / 2)
