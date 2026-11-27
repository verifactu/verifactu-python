import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import verifactu
from verifactu import errors

HERE = os.path.dirname(__file__)
with open(os.path.join(HERE, "webhook-signature-vector.json"), encoding="utf-8") as f:
    VECTOR = json.load(f)


def test_signature_vector():
    v = VECTOR
    event = verifactu.verify_signature(v["body"], v["header"], v["secret"], now=v["t"])
    assert event["type"] == "record.accepted"
    assert verifactu.verify_signature(v["body"].encode(), v["header"], v["secret"], now=v["t"]) == event
    with pytest.raises(verifactu.SignatureError):
        verifactu.verify_signature(v["tampered_body"], v["header"], v["secret"], now=v["t"])
    with pytest.raises(verifactu.SignatureError):
        verifactu.verify_signature(v["body"], v["header"], v["secret"], now=v["t"] + 301)
    verifactu.verify_signature(v["body"], v["header"], v["secret"], now=v["t"] + 300)
    with pytest.raises(verifactu.SignatureError):
        verifactu.verify_signature(v["body"], v["header"], "whsec_wrong", now=v["t"])
    for bad in ["", "garbage", "t=abc,v1=00", "v1=" + "0" * 64, "t=%d" % v["t"]]:
        with pytest.raises(verifactu.SignatureError):
            verifactu.verify_signature(v["body"], bad, v["secret"], now=v["t"])


def test_signature_accepts_any_matching_v1():
    v = VECTOR
    header = "t=%d,v1=%s,v1=%s" % (v["t"], "0" * 64, v["header"].split("v1=")[1])
    assert verifactu.verify_signature(v["body"], header, v["secret"], now=v["t"])


class Stub:
    """In-process HTTP server answering from a script of (status, headers, body)."""

    def __init__(self, script):
        self.script = list(script)
        self.requests = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                stub.requests.append(
                    (self.command, self.path, dict(self.headers), self.rfile.read(n))
                )
                status, headers, body = stub.script.pop(0)
                raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                self.send_response(status)
                for k, val in headers.items():
                    self.send_header(k, val)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PATCH = do_DELETE = _handle

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def stub():
    made = []

    def make(script):
        s = Stub(script)
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()


def client(stub, **kw):
    c = verifactu.Client("vf_test_x", base_url=stub.url, **kw)
    c.sleeps = []
    c._sleep = c.sleeps.append
    return c


PROBLEM = {
    "type": "https://www.verifactu.com/api/errores/#vf.validation.failed",
    "title": "Invalid",
    "status": 422,
    "detail": "Bad field",
    "instance": "/requests/req_123",
    "code": "vf.validation.failed",
    "errors": [{"field": "/nif", "code": "invalid", "message": "bad"}],
}


def test_headers_and_pass_through(stub):
    s = stub([(200, {"X-Request-Id": "req_9"}, {"data": [], "next": None, "new_field": 1})])
    c = client(s)
    out = c.list_issuers(limit=5)
    assert out["new_field"] == 1
    method, path, headers, _ = s.requests[0]
    assert (method, path) == ("GET", "/v1/issuers?limit=5")
    assert headers["Authorization"] == "Bearer vf_test_x"
    assert headers["User-Agent"] == "verifactu-python/" + verifactu.__version__
    assert headers["Accept"] == "application/json"
    assert "Idempotency-Key" not in headers
    assert c.last_response.request_id == "req_9"


def test_api_key_from_env(monkeypatch):
    monkeypatch.setenv("VERIFACTU_API_KEY", "vf_test_env")
    assert verifactu.Client()._api_key == "vf_test_env"
    monkeypatch.delenv("VERIFACTU_API_KEY")
    with pytest.raises(verifactu.VerifactuError):
        verifactu.Client()


@pytest.mark.parametrize("status,cls", [
    (400, verifactu.ValidationError), (401, verifactu.AuthenticationError),
    (403, verifactu.PermissionDeniedError), (404, verifactu.NotFoundError),
    (409, verifactu.ConflictError), (422, verifactu.ValidationError),
    (500, verifactu.ServerError), (418, verifactu.APIError),
])
def test_error_mapping(stub, status, cls):
    s = stub([(status, {"Content-Type": "application/problem+json"}, dict(PROBLEM, status=status))])
    with pytest.raises(cls) as ei:
        client(s).get_issuer("iss_1")
    e = ei.value
    assert type(e) is cls and e.status == status
    assert e.code == "vf.validation.failed" and e.title == "Invalid" and e.detail == "Bad field"
    assert e.errors[0]["field"] == "/nif"
    assert e.request_id == "req_123"
    assert json.loads(e.body)["code"] == e.code
    assert len(s.requests) == 1  # 4xx and 500 are never retried


def test_non_problem_body(stub):
    s = stub([(502, {}, "<html>bad gateway</html>")])
    with pytest.raises(verifactu.ServerError) as ei:
        client(s).get_issuer("iss_1")
    assert ei.value.code == "" and ei.value.errors == [] and "bad gateway" in ei.value.body


def test_retry_after_and_cap(stub):
    s = stub([
        (429, {"Retry-After": "3"}, dict(PROBLEM, status=429)),
        (503, {"Retry-After": "999"}, dict(PROBLEM, status=503)),
        (200, {}, {"ok": True}),
    ])
    c = client(s)
    assert c.get_issuer("iss_1") == {"ok": True}
    assert c.sleeps == [3.0, 60.0]


def test_backoff_and_give_up(stub):
    s = stub([(503, {}, PROBLEM)] * 3)
    c = client(s, max_retries=2)
    with pytest.raises(verifactu.ServerError):
        c.get_issuer("iss_1")
    assert len(s.requests) == 3
    assert 0.25 <= c.sleeps[0] <= 0.5 and 0.5 <= c.sleeps[1] <= 1.0


def test_rate_limit_error_carries_retry_after(stub):
    s = stub([(429, {"Retry-After": "7"}, dict(PROBLEM, status=429))])
    with pytest.raises(verifactu.RateLimitError) as ei:
        client(s, max_retries=0).get_issuer("iss_1")
    assert ei.value.retry_after == 7.0


def test_parse_retry_after():
    assert errors.parse_retry_after("5") == 5.0
    assert errors.parse_retry_after(None) is None
    assert errors.parse_retry_after("Wed, 21 Oct 2026 07:28:00 GMT") is None
    assert errors.parse_retry_after("-1") is None


def test_idempotency_key_generated_once_and_reused(stub):
    s = stub([
        (429, {"Retry-After": "0"}, dict(PROBLEM, status=429)),
        (201, {"Idempotent-Replayed": "true", "X-Request-Id": "req_1"}, {"id": "iss_1"}),
    ])
    c = client(s)
    assert c.create_issuer({"nif": "1"}) == {"id": "iss_1"}
    keys = [r[2]["Idempotency-Key"] for r in s.requests]
    assert len(keys) == 2 and keys[0] == keys[1] and len(keys[0]) == 36
    assert s.requests[0][2]["Content-Type"] == "application/json"
    assert c.last_response.replayed is True
    # a new call gets a new key
    s2 = stub([(201, {}, {"id": "iss_2"})])
    c2 = client(s2)
    c2.create_issuer({"nif": "1"}, idempotency_key="mine")
    assert s2.requests[0][2]["Idempotency-Key"] == "mine"
    assert c2.last_response.replayed is False


def test_connection_error_is_retried_then_raised():
    c = verifactu.Client("k", base_url="http://127.0.0.1:1", max_retries=2)
    sleeps = []
    c._sleep = sleeps.append
    with pytest.raises(verifactu.APIConnectionError):
        c.get_issuer("iss_1")
    assert len(sleeps) == 2


def test_pagination_iterator(stub):
    s = stub([
        (200, {}, {"data": [{"id": 1}, {"id": 2}], "next": "c2"}),
        (200, {}, {"data": [{"id": 3}], "next": None}),
    ])
    assert [i["id"] for i in client(s).iter_records("iss_1", limit=2)] == [1, 2, 3]
    assert s.requests[1][1].endswith("cursor=c2&limit=2")


def test_delete_returns_none(stub):
    s = stub([(204, {}, "")])
    assert client(s).delete_webhook("wh_1") is None
    assert s.requests[0][0] == "DELETE"


def test_signature_rejects_missing_or_empty_secret():
    v = VECTOR
    for secret in (None, "", b""):
        with pytest.raises(verifactu.SignatureError):
            verifactu.verify_signature(v["body"], v["header"], secret, now=v["t"])


@pytest.mark.parametrize("bad", ["", ".", "..", None, 5])
def test_bad_path_ids_rejected_before_any_request(stub, bad):
    s = stub([])
    c = client(s)
    calls = [
        lambda: c.get_issuer(bad), lambda: c.update_issuer(bad, {}),
        lambda: c.create_records(bad, {}), lambda: c.list_records(bad),
        lambda: c.get_record(bad), lambda: c.delete_webhook(bad),
        lambda: c.list_deliveries(bad), lambda: c.redeliver(bad),
    ]
    for call in calls:
        with pytest.raises(ValueError):
            call()
    assert s.requests == []


def test_path_ids_percent_encoded_as_one_segment(stub):
    s = stub([(200, {}, {}), (200, {}, {})])
    c = client(s)
    c.get_issuer("a/b c+d")
    c.get_record("..x")
    assert s.requests[0][1] == "/v1/issuers/a%2Fb%20c%2Bd"
    assert s.requests[1][1] == "/v1/records/..x"


def test_redirects_are_not_followed(stub):
    target = stub([(200, {}, {"data": [], "next": None})])
    s = stub([(301, {"Location": target.url + "/v1/issuers/iss_1/records"}, "")])
    with pytest.raises(verifactu.APIError) as ei:
        client(s).create_records("iss_1", {"records": []})
    assert ei.value.status == 301
    assert target.requests == [] and len(s.requests) == 1


def test_repr_never_shows_the_key():
    c = verifactu.Client("vf_test_SECRET", base_url="http://x")
    assert "SECRET" not in repr(c) and "SECRET" not in str(c)


def test_idempotency_in_progress_is_retried_with_same_key(stub):
    inprog = dict(PROBLEM, status=409, code="vf.idempotency.in_progress")
    s = stub([(409, {}, inprog), (201, {}, {"id": "iss_1"})])
    c = client(s)
    assert c.create_issuer({"nif": "1"}) == {"id": "iss_1"}
    keys = [r[2]["Idempotency-Key"] for r in s.requests]
    assert len(keys) == 2 and keys[0] == keys[1]
    assert len(c.sleeps) == 1


def test_other_409_is_not_retried(stub):
    s = stub([(409, {}, dict(PROBLEM, status=409, code="vf.idempotency.key_reused"))])
    with pytest.raises(verifactu.ConflictError):
        client(s).create_issuer({"nif": "1"})
    assert len(s.requests) == 1


def test_in_progress_gives_up_after_max_retries(stub):
    inprog = dict(PROBLEM, status=409, code="vf.idempotency.in_progress")
    s = stub([(409, {}, inprog)] * 2)
    with pytest.raises(verifactu.ConflictError):
        client(s, max_retries=1).create_issuer({"nif": "1"})
    assert len(s.requests) == 2


def test_patch_is_retried_on_network_error():
    c = verifactu.Client("k", base_url="http://127.0.0.1:1", max_retries=1)
    c._sleep = lambda _s: None
    with pytest.raises(verifactu.APIConnectionError):
        c.update_issuer("iss_1", {})


def test_signature_malformed_input_is_always_signature_error():
    v = VECTOR
    t = v["t"]
    good = v["header"].split("v1=")[1]
    for header in ["t=١٧,v1=" + "0" * 64, "t=%d,v1=é" % t, "t=%d,v1=zz" % t,
                   "t=-5,v1=" + good, "t=%d,v1=%s" % (t, "é" * 64), None, b"t=1,v1=00"]:
        with pytest.raises(verifactu.SignatureError):
            verifactu.verify_signature(v["body"], header, v["secret"], now=t)
    for secret in (5, object()):
        with pytest.raises(verifactu.SignatureError):
            verifactu.verify_signature(v["body"], v["header"], secret, now=t)


def test_signature_accepts_bytes_secret():
    v = VECTOR
    assert verifactu.verify_signature(v["body"], v["header"], v["secret"].encode(), now=v["t"])


def test_builtin_names_not_shadowed():
    assert not hasattr(verifactu, "ConnectionError") and not hasattr(verifactu, "PermissionError")
    assert issubclass(verifactu.APIConnectionError, verifactu.VerifactuError)
    assert issubclass(verifactu.PermissionDeniedError, verifactu.APIError)
