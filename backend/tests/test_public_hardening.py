from fastapi.testclient import TestClient

from attackgraph.api.app import create_app
from attackgraph.config import AnalysisSettings
from attackgraph.workspace import Workspace

HEADERS = ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy",
           "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy")


def make(deploy, **upd):
    return create_app(Workspace(deploy.model_copy(update=upd), AnalysisSettings()))


def test_security_headers_on_every_response(deploy):
    c = TestClient(make(deploy), raise_server_exceptions=False)
    for path in ("/api/health", "/api/summary", "/api/nope", "/.well-known/security.txt"):
        r = c.get(path)
        for h in HEADERS:
            assert h in r.headers, (path, h)
    assert c.get("/api/health").headers["cache-control"] == "no-store"


def test_hsts_over_https(deploy):
    c = TestClient(make(deploy), base_url="https://testserver")
    assert "max-age" in c.get("/api/health").headers["strict-transport-security"]


def test_csrf_header_required(deploy):
    app = make(deploy)
    bare = TestClient(app, raise_server_exceptions=False, headers={"X-Requested-With": ""})
    assert bare.post("/api/datasets/clear").status_code == 403
    assert TestClient(app).post("/api/datasets/clear").status_code == 200


def test_read_only_public_mode(deploy):
    c = TestClient(make(deploy, public_readonly=True, enable_docs=False), raise_server_exceptions=False)
    for path in ("/api/datasets/clear", "/api/datasets/sample", "/api/stream/flush", "/api/settings/reset",
                 "/api/stream/replay", "/api/backend/neo4j/sync", "/api/entities/user:sameer/status"):
        r = c.post(path, json={})
        assert r.status_code == 403 and "read-only" in r.json()["detail"], path
    assert c.put("/api/settings", json={}).status_code == 403
    assert c.get("/api/summary").json()["events"] > 1000
    assert c.post("/api/paths", json={"source": "user:sameer", "targets": ["database:FINANCE-DB"], "max_hops": 5}).status_code == 200
    assert c.get("/api/health").json()["read_only"] is True
    assert c.get("/api/docs").status_code == 404 and c.get("/api/openapi.json").status_code == 404


def test_blast_radius_for_all_sample_accounts_in_public_mode(deploy):
    client = TestClient(make(deploy, public_readonly=True))
    accounts = client.get("/api/accounts").json()
    assert accounts == sorted(row["id"] for row in client.get("/api/entities?type=user").json())
    assert {"user:a.verma", "user:sameer", "user:svc_backup"} <= set(accounts)
    for account in accounts:
        result = client.get(f"/api/blast-radius/{account}")
        assert result.status_code == 200
        assert result.json()["source"] == account


def test_rate_limit_and_body_limit(deploy):
    c = TestClient(make(deploy, rate_limit_per_min=5), raise_server_exceptions=False)
    codes = [c.get("/api/health").status_code for _ in range(7)]
    assert codes[:5] == [200] * 5 and codes[-1] == 429
    c2 = TestClient(make(deploy), raise_server_exceptions=False)
    big = c2.post("/api/stream/events", content=b"x" * (3 * 1024 * 1024), headers={"Content-Type": "application/json"})
    assert big.status_code == 413


def test_security_txt_and_robots(deploy):
    c = TestClient(make(deploy, security_contact="mailto:team@example.com"))
    assert "Contact: mailto:team@example.com" in c.get("/.well-known/security.txt").text
    assert "Disallow: /api/" in c.get("/robots.txt").text
