"""End-to-end FastAPI + SQLite WAL integration tests."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from starlette.types import Message

from backend.app.config import Settings
from backend.app.db.repositories import ProjectRepository, SnapshotRepository
from backend.app.db.session import create_session_factory, create_sqlite_engine, init_db
from backend.app.main import MaxRequestBodyMiddleware, create_app
from engine.ingestion import ingest_report_bytes
from engine.models.snapshot import ProjectScope

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def _login_default(
    client: TestClient,
    username: str = "riskdelta",
    password: str = "riskdelta",
) -> None:
    res = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert res.status_code == 200, res.text


def test_api_project_ingest_compare_and_timeline(tmp_path: Path) -> None:
    db_path = tmp_path / "api_test.db"
    settings = Settings(env="test", data_dir=tmp_path, db_path=db_path)
    app = create_app(settings=settings)

    t0_payload = json.loads((FIXTURES_DIR / "t0.sarif").read_text(encoding="utf-8"))
    t1_payload = json.loads((FIXTURES_DIR / "t1.sarif").read_text(encoding="utf-8"))

    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["x-frame-options"] == "DENY"

        _login_default(client)

        proj_res = client.post(
            "/api/v1/projects",
            json={"name": "riskdelta-core", "environment": "local", "criticality_tier": 4},
        )
        assert proj_res.status_code == 201
        project_id = proj_res.json()["id"]

        # Duplicate project name rejected cleanly
        dup_res = client.post("/api/v1/projects", json={"name": "riskdelta-core"})
        assert dup_res.status_code == 409

        s0_res = client.post(
            "/api/v1/snapshots/ingest",
            json={
                "project_id": project_id,
                "source_commit_sha": "aaa111",
                "branch": "main",
                "report": t0_payload,
            },
        )
        assert s0_res.status_code == 201
        s0_id = s0_res.json()["id"]

        s1_res = client.post(
            "/api/v1/snapshots/ingest",
            json={
                "project_id": project_id,
                "source_commit_sha": "bbb222",
                "branch": "main",
                "report": t1_payload,
            },
        )
        assert s1_res.status_code == 201
        s1_id = s1_res.json()["id"]

        # Re-ingest t0 at t2 to verify sequential REGRESSED detection on timeline
        s2_res = client.post(
            "/api/v1/snapshots/ingest",
            json={
                "project_id": project_id,
                "source_commit_sha": "ccc333",
                "branch": "main",
                "report": t0_payload,
            },
        )
        assert s2_res.status_code == 201

        cmp_res = client.post(
            "/api/v1/deltas/compare",
            json={"baseline_snapshot_id": s0_id, "target_snapshot_id": s1_id},
        )
        assert cmp_res.status_code == 200
        delta = cmp_res.json()
        assert delta["counts"]["persisting"] == 1
        assert delta["counts"]["persisting_relocated"] == 1
        assert delta["counts"]["new"] == 1
        assert delta["counts"]["disappeared_unverified"] == 1

        timeline_res = client.get(f"/api/v1/deltas/timeline/{project_id}")
        assert timeline_res.status_code == 200
        timeline = timeline_res.json()
        assert len(timeline) == 2
        # t1 -> t2 reintroduces the secret finding that disappeared at t1
        assert timeline[1]["counts"]["regressed"] == 1
        assert timeline[1]["verification_status"] == "regression_detected"


def test_api_rejects_malicious_path_traversal_sarif(tmp_path: Path) -> None:
    db_path = tmp_path / "sec_test.db"
    app = create_app(settings=Settings(env="test", data_dir=tmp_path, db_path=db_path))

    bad_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "evil-scanner"}},
                "results": [
                    {
                        "ruleId": "R1",
                        "message": {"text": "Traversal attempt"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "../../etc/shadow"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }

    with TestClient(app) as client:
        _login_default(client)
        proj = client.post("/api/v1/projects", json={"name": "sec-proj"}).json()
        res = client.post(
            "/api/v1/snapshots/ingest",
            json={"project_id": proj["id"], "report": bad_sarif},
        )
        assert res.status_code == 422
        assert "traversal" in res.json()["detail"].lower()


def test_api_upload_multipart_and_query_delta(tmp_path: Path) -> None:
    db_path = tmp_path / "upload_test.db"
    app = create_app(settings=Settings(env="test", data_dir=tmp_path, db_path=db_path))

    t0_bytes = (FIXTURES_DIR / "t0.sarif").read_bytes()
    t1_bytes = (FIXTURES_DIR / "t1.sarif").read_bytes()

    with TestClient(app) as client:
        _login_default(client)
        proj = client.post("/api/v1/projects", json={"name": "upload-proj"}).json()
        project_id = proj["id"]

        up0 = client.post(
            "/api/v1/snapshots/upload",
            data={"project_id": project_id, "branch": "main"},
            files={"file": ("t0.sarif", t0_bytes, "application/json")},
        )
        assert up0.status_code == 201
        s0_id = up0.json()["id"]

        up1 = client.post(
            "/api/v1/snapshots/upload",
            data={"project_id": project_id, "branch": "main"},
            files={"file": ("t1.sarif", t1_bytes, "application/json")},
        )
        assert up1.status_code == 201
        s1_id = up1.json()["id"]

        list_res = client.get("/api/v1/snapshots", params={"project_id": project_id})
        assert list_res.status_code == 200
        assert len(list_res.json()) == 2

        delta_res = client.get(
            "/api/v1/deltas", params={"baseline_id": s0_id, "target_id": s1_id}
        )
        assert delta_res.status_code == 200
        assert delta_res.json()["counts"]["persisting_relocated"] == 1


def test_api_rejects_oversized_multipart_before_spooling(tmp_path: Path) -> None:
    db_path = tmp_path / "size_limit.db"
    settings = Settings(
        env="test",
        data_dir=tmp_path,
        db_path=db_path,
        max_report_bytes=1024,
    )
    app = create_app(settings=settings)

    oversized_bytes = b"{" + (b" " * 4096) + b"}"
    with TestClient(app) as client:
        _login_default(client)
        proj = client.post("/api/v1/projects", json={"name": "size-proj"}).json()
        res = client.post(
            "/api/v1/snapshots/upload",
            data={"project_id": proj["id"]},
            files={"file": ("big.sarif", oversized_bytes, "application/json")},
        )
        assert res.status_code == 413
        assert "exceeds maximum allowed size" in res.json()["detail"].lower()
        assert res.headers["x-content-type-options"] == "nosniff"


def test_asgi_middleware_blocks_chunked_oversized_body_without_content_length() -> None:
    async def dummy_app(scope: Any, receive: Any, send: Any) -> None:
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    middleware = MaxRequestBodyMiddleware(dummy_app, max_report_bytes=1024)
    chunks = [b"a" * 900, b"b" * 900]
    sent_messages: list[Message] = []

    async def fake_receive() -> Message:
        if chunks:
            data = chunks.pop(0)
            return {"type": "http.request", "body": data, "more_body": bool(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def fake_send(message: Message) -> None:
        sent_messages.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/snapshots/upload",
        "headers": [(b"content-type", b"multipart/form-data; boundary=abc")],
    }
    asyncio.run(middleware(scope, fake_receive, fake_send))

    assert sent_messages[0]["status"] == 413
    assert b"exceeds maximum allowed size" in sent_messages[1]["body"].lower()


def test_api_timeline_deterministic_tie_breaking_equal_timestamps(tmp_path: Path) -> None:
    db_path = tmp_path / "tie_break.db"
    settings = Settings(env="test", data_dir=tmp_path, db_path=db_path)
    engine = create_sqlite_engine(db_path)
    init_db(engine)
    session_factory = create_session_factory(engine)

    same_ts = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)
    finding_report = json.dumps(
        {
            "schema_version": "1.0",
            "scanner": "custom",
            "findings": [
                {
                    "rule_id": "TIE-001",
                    "title": "Regressing finding",
                    "severity": "high",
                    "asset_path": "app/main.py",
                    "start_line": 5,
                    "snippet": "eval(user_input)",
                }
            ],
        }
    ).encode("utf-8")
    empty_report = json.dumps(
        {"schema_version": "1.0", "scanner": "custom", "findings": []}
    ).encode("utf-8")

    with session_factory() as db:
        proj = ProjectRepository(db).create(ProjectScope(id="proj-tie", name="tie-proj"))
        snap_repo = SnapshotRepository(db)

        s_a = ingest_report_bytes(finding_report, project_id=proj.id)
        s_a.id = "snap-a"
        s_a.captured_at = same_ts

        s_b = ingest_report_bytes(empty_report, project_id=proj.id)
        s_b.id = "snap-b"
        s_b.captured_at = same_ts

        s_c = ingest_report_bytes(finding_report, project_id=proj.id)
        s_c.id = "snap-c"
        s_c.captured_at = same_ts

        # Persist out of id order to verify explicit (captured_at, id) sorting
        snap_repo.create(s_c)
        snap_repo.create(s_a)
        snap_repo.create(s_b)
    engine.dispose()

    app = create_app(settings=settings)
    with TestClient(app) as client:
        _login_default(client)
        snaps = client.get("/api/v1/snapshots", params={"project_id": "proj-tie"}).json()
        assert [s["id"] for s in snaps] == ["snap-a", "snap-b", "snap-c"]

        timeline = client.get("/api/v1/deltas/timeline/proj-tie").json()
        assert len(timeline) == 2
        assert timeline[0]["baseline_snapshot_id"] == "snap-a"
        assert timeline[0]["target_snapshot_id"] == "snap-b"
        assert timeline[0]["counts"]["disappeared_unverified"] == 1

        assert timeline[1]["baseline_snapshot_id"] == "snap-b"
        assert timeline[1]["target_snapshot_id"] == "snap-c"
        assert timeline[1]["counts"]["regressed"] == 1
        assert timeline[1]["verification_status"] == "regression_detected"

        # Direct compare endpoint must also resolve snap-a as prior to snap-b despite equal ts
        cmp_res = client.post(
            "/api/v1/deltas/compare",
            json={"baseline_snapshot_id": "snap-b", "target_snapshot_id": "snap-c"},
        )
        assert cmp_res.status_code == 200
        assert cmp_res.json()["counts"]["regressed"] == 1


def test_auth_requires_session_for_protected_routes_and_allows_public(tmp_path: Path) -> None:
    db_path = tmp_path / "auth_guard.db"
    app = create_app(settings=Settings(env="test", data_dir=tmp_path, db_path=db_path))

    with TestClient(app) as client:
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/auth/me").status_code == 401
        assert client.get("/api/v1/projects").status_code == 401
        assert client.post("/api/v1/projects", json={"name": "unauth"}).status_code == 401
        assert client.get("/api/v1/snapshots").status_code == 401
        assert client.get("/api/v1/deltas/timeline/proj-1").status_code == 401
        assert (
            client.post(
                "/api/v1/deltas/compare",
                json={"baseline_snapshot_id": "a", "target_snapshot_id": "b"},
            ).status_code
            == 401
        )


def test_auth_default_login_cookie_and_cors_credentials(tmp_path: Path) -> None:
    db_path = tmp_path / "auth_login.db"
    app = create_app(settings=Settings(env="test", data_dir=tmp_path, db_path=db_path))

    with TestClient(app) as client:
        res = client.post(
            "/api/v1/auth/login",
            json={"username": "riskdelta", "password": "riskdelta"},
            headers={"Origin": "http://127.0.0.1:3000"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["username"] == "riskdelta"
        assert body["is_default_password"] is True
        assert res.headers.get("access-control-allow-credentials") == "true"
        assert res.headers.get("access-control-allow-origin") == "http://127.0.0.1:3000"

        set_cookie = res.headers.get("set-cookie", "").lower()
        assert "riskdelta_session=" in set_cookie
        assert "httponly" in set_cookie
        assert "samesite=lax" in set_cookie

        me_res = client.get("/api/v1/auth/me")
        assert me_res.status_code == 200
        assert me_res.json()["username"] == "riskdelta"


def test_auth_invalid_password_and_rate_limiting(tmp_path: Path) -> None:
    db_path = tmp_path / "auth_ratelimit.db"
    settings = Settings(
        env="test",
        data_dir=tmp_path,
        db_path=db_path,
        auth_rate_limit_max_attempts=3,
        auth_rate_limit_window_sec=60,
    )
    app = create_app(settings=settings)

    with TestClient(app) as client:
        for _ in range(3):
            bad = client.post(
                "/api/v1/auth/login",
                json={"username": "riskdelta", "password": "wrong-password"},
            )
            assert bad.status_code == 401

        blocked = client.post(
            "/api/v1/auth/login",
            json={"username": "riskdelta", "password": "riskdelta"},
        )
        assert blocked.status_code == 429
        assert "retry-after" in blocked.headers


def test_auth_change_password_revokes_other_sessions_and_logout_revokes_current(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "auth_change_pw.db"
    app = create_app(settings=Settings(env="test", data_dir=tmp_path, db_path=db_path))

    with TestClient(app) as client_one, TestClient(app) as client_two:
        _login_default(client_one)
        _login_default(client_two)

        # Wrong current password rejected cleanly with 400
        bad_change = client_one.post(
            "/api/v1/auth/change-password",
            json={"current_password": "wrong-password", "new_password": "NewStrongPassword!9"},
        )
        assert bad_change.status_code == 400

        # Short new password rejected by Pydantic min_length=8
        short_change = client_one.post(
            "/api/v1/auth/change-password",
            json={"current_password": "riskdelta", "new_password": "short"},
        )
        assert short_change.status_code == 422

        ok_change = client_one.post(
            "/api/v1/auth/change-password",
            json={"current_password": "riskdelta", "new_password": "NewStrongPassword!9"},
        )
        assert ok_change.status_code == 200
        assert ok_change.json()["is_default_password"] is False

        # Current session stays valid; other session is revoked
        assert client_one.get("/api/v1/auth/me").status_code == 200
        assert client_two.get("/api/v1/auth/me").status_code == 401

        # Old default password no longer works
        old_login = client_two.post(
            "/api/v1/auth/login",
            json={"username": "riskdelta", "password": "riskdelta"},
        )
        assert old_login.status_code == 401

        # New password works
        _login_default(client_two, password="NewStrongPassword!9")
        assert client_two.get("/api/v1/auth/me").status_code == 200

        # Logout revokes session in SQLite
        saved_cookie = client_two.cookies.get("riskdelta_session")
        assert saved_cookie is not None
        logout_res = client_two.post("/api/v1/auth/logout")
        assert logout_res.status_code == 200
        assert client_two.get("/api/v1/auth/me").status_code == 401

        # Even replaying the raw cookie fails because the DB session row was deleted
        client_two.cookies.set("riskdelta_session", saved_cookie)
        replay_res = client_two.get("/api/v1/auth/me")
        assert replay_res.status_code == 401



