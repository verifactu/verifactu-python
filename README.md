# verifactu-python

Python client for the verifactu.com API. Python 3.9+, standard library only.

## Install

Not yet published to PyPI; install from GitHub:

```
pip install git+https://github.com/verifactu/verifactu-python.git
```

## Quick start

```python
import verifactu

client = verifactu.Client("vf_test_...")  # or set VERIFACTU_API_KEY
# Keys starting with vf_test_ work against the AEAT test environment.

issuer = client.create_issuer({
    "nif": "89890001K",
    "legal_name": "Tienda Ejemplo SL",
    "issuance_model": "own",
})

result = client.create_records(issuer["id"], {"records": [{
    "operation": "registration",
    "invoice_number": "A-2026-0001",
    "issue_date": "2026-11-27",
    "invoice_type": "F1",
    "description": "Venta de material de oficina",
    "recipients": [{"name": "Cliente Ejemplo SL", "nif": "89890002E"}],
    "lines": [{"regime_key": "01", "qualification": "S1", "tax_rate": "21", "base": "100.00"}],
    "total_tax_amount": "21.00",
    "total_amount": "121.00",
}]})
record = result["records"][0]
print(record["hash"], record["qr"]["url"])
```

Request bodies and responses are plain `dict`s with the API's field names, unchanged.

Methods: `create_issuer`, `list_issuers`, `get_issuer`, `update_issuer`, `create_records`,
`list_records`, `get_record`, `create_webhook`, `list_webhooks`, `delete_webhook`,
`list_deliveries`, `redeliver`, `get_usage`.

### Verify a webhook

```python
event = verifactu.verify_signature(
    raw_body,                              # bytes or str, exactly as received
    request.headers["Verifactu-Signature"],
    "whsec_...",                           # the secret returned by create_webhook
)  # raises verifactu.SignatureError; tolerance defaults to 300 s
```

## Errors

Non-2xx responses raise `verifactu.APIError` with `status`, `code`, `title`, `detail`,
`errors`, `request_id`, `retry_after` and the raw `body`. Subclasses: `AuthenticationError` (401),
`PermissionError` (403), `NotFoundError` (404), `ConflictError` (409), `ValidationError` (400, 422),
`RateLimitError` (429), `ServerError` (5xx). `verifactu.ConnectionError` is raised when the network
fails after the last retry. All derive from `verifactu.VerifactuError`.

## Retries and idempotency

429, 503 and network failures are retried up to `max_retries` times (default 2), waiting
`Retry-After` (at most 60 s) or an exponential backoff with jitter. Other 4xx and 500 are never
retried. Every POST sends an `Idempotency-Key`: yours (`idempotency_key=...`) or a UUID generated
once per call and reused on every retry.

`client.last_response` holds `status`, `headers`, `request_id` and `replayed`
(`Idempotent-Replayed: true`) of the most recent call.

## Pagination

List methods return one page, `{"data": [...], "next": ...}`, and take `cursor` and `limit`.
`iter_issuers`, `iter_records`, `iter_webhooks` and `iter_deliveries` are generators that follow
`next` until it is null. For `list_records`, the `from` filter is passed as `from_`.

## Tests

```
pip install pytest
PYTHONPATH=src python -m pytest
```

The integration test runs only when `VERIFACTU_API_KEY`, `VERIFACTU_BASE_URL` and
`VERIFACTU_TEST_NIF` are set.

## Links

Docs: https://www.verifactu.com/api/ ·
Contract: https://github.com/verifactu/api ·
Questions: https://github.com/verifactu/api/discussions
