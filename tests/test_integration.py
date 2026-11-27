"""Runs against the real API (see README); skipped without the environment."""
import os
import time
import uuid

import pytest

import verifactu

KEY = os.environ.get("VERIFACTU_API_KEY")
BASE = os.environ.get("VERIFACTU_BASE_URL")
NIF = os.environ.get("VERIFACTU_TEST_NIF")

pytestmark = pytest.mark.skipif(
    not (KEY and BASE and NIF), reason="VERIFACTU_API_KEY, VERIFACTU_BASE_URL, VERIFACTU_TEST_NIF not set"
)

FINAL = ("accepted", "accepted_with_errors", "rejected", "duplicate")


def test_full_flow():
    c = verifactu.Client(KEY, base_url=BASE)

    key = "py-" + uuid.uuid4().hex
    body = {
        "nif": NIF, "legal_name": "Tienda Ejemplo SL", "reference": "customer-1042",
        "user_ref": "user-77", "issuance_model": "own",
    }
    issuer = c.create_issuer(body, idempotency_key=key)
    assert issuer["id"].startswith("iss_") and not c.last_response.replayed
    again = c.create_issuer(body, idempotency_key=key)
    assert again["id"] == issuer["id"] and c.last_response.replayed is True
    assert c.last_response.request_id

    page = c.list_issuers(nif=NIF)
    assert any(i["id"] == issuer["id"] for i in page["data"])
    assert c.get_issuer(issuer["id"])["id"] == issuer["id"]
    updated = c.update_issuer(issuer["id"], {"representation": {
        "status": "registered", "type": "direct", "document_ref": "REP-2026-118", "date": "2026-11-02"}})
    assert updated["id"] == issuer["id"]

    hook = c.create_webhook({"url": "https://example.com/hooks/verifactu",
                             "events": ["record.accepted", "record.rejected"]})
    assert hook["secret"]

    def record(n):
        return {
            "operation": "registration", "reference": "order-%d" % n,
            "invoice_number": "A-2026-%04d" % n, "issue_date": "2026-11-27", "invoice_type": "F1",
            "description": "Venta de material de oficina",
            "recipients": [{"name": "Cliente Ejemplo SL", "nif": "89890002E"}],
            "lines": [{"regime_key": "01", "qualification": "S1", "tax_rate": "21", "base": "100.00"}],
            "total_tax_amount": "21.00", "total_amount": "121.00",
        }

    result = c.create_records(issuer["id"], {"records": [record(1), record(2)]})
    assert len(result["records"]) == 2
    first = result["records"][0]
    assert first["hash"] and first["qr"]

    deadline = time.time() + 60
    while True:
        rec = c.get_record(first["id"])
        if rec["status"] in FINAL or time.time() > deadline:
            break
        time.sleep(1)
    assert rec["status"] in FINAL, rec["status"]

    one = c.list_records(issuer["id"], limit=1)
    assert len(one["data"]) == 1 and one["next"]
    assert len(list(c.iter_records(issuer["id"], limit=1))) == 2

    today = time.strftime("%Y-%m-%d", time.gmtime())
    assert isinstance(c.get_usage(today, today), dict)
    assert any(w["id"] == hook["id"] for w in c.list_webhooks()["data"])
    c.list_deliveries(hook["id"])
    assert c.delete_webhook(hook["id"]) is None

    with pytest.raises(verifactu.AuthenticationError) as ei:
        verifactu.Client("vf_test_bad", base_url=BASE).list_issuers()
    assert ei.value.code == "vf.authentication.invalid_key"
    with pytest.raises(verifactu.ValidationError) as ei:
        c.create_issuer(dict(body, bogus_field=1))
    assert ei.value.errors
    with pytest.raises(verifactu.NotFoundError):
        c.get_record("rec_doesnotexist")


def test_readme_quick_start_runs():
    import re
    readme = os.path.join(os.path.dirname(__file__), "..", "README.md")
    with open(readme, encoding="utf-8") as f:
        text = f.read()
    blocks = re.findall(r"```python\n(.*?)```", text, re.S)
    code = blocks[0].replace('verifactu.Client("vf_test_...")', "verifactu.Client(%r, base_url=%r)" % (KEY, BASE))
    code = code.replace("89890001K", NIF)
    # the bench shares one NIF with test_full_flow: keep the invoice number unique
    code = code.replace("A-2026-0001", "README-" + uuid.uuid4().hex[:8])
    assert "base_url" in code
    ns = {}
    exec(compile(code, "README.md", "exec"), ns)
    assert ns["record"]["hash"] and ns["record"]["qr"]["url"]
    for extra in blocks[1:]:  # the webhook sample must at least define and import cleanly
        exec(compile(extra, "README.md", "exec"), {"verifactu": verifactu})
