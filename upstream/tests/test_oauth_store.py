"""The OAuth store under concurrent use, and what its errors say."""

import importlib
import sqlite3
import sys
import time
import traceback
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from mcp.shared.auth import OAuthClientInformationFull

MCP_ROOT = Path(__file__).resolve().parents[1]  # cognee-mcp/
if str(MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(MCP_ROOT))

oauth_store = importlib.import_module("src.oauth_store")
identity_bridge = importlib.import_module("src.identity_bridge")

LATER = 2**40
TOKEN = {"client_id": "client-1", "scopes": ["a", "b"], "user_email": "alice@acme.com"}
CODE = {
    **TOKEN,
    "code_challenge": "challenge",
    "redirect_uri": "https://chat.example.com/callback",
    "redirect_uri_provided_explicitly": True,
}
TABLES = ("oauth_auth_codes", "oauth_access_tokens", "oauth_refresh_tokens")


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "oauth.db")


@pytest.fixture
async def store(path):
    s = oauth_store.OAuthStore(f"sqlite+aiosqlite:///{path}")
    yield s
    await s.close()


@pytest.fixture
def other(path):
    """Opens the file as another program would, and runs statements there."""
    opened = []

    def run(*statements):
        db = sqlite3.connect(path, isolation_level=None)
        opened.append(db)
        for statement in statements:
            db.execute(statement).fetchone()
        return db

    yield run
    for db in opened:
        db.close()


async def _save(store, name, expires_at=LATER):
    await store.save_auth_code(name, **CODE, expires_at=expires_at)
    await store.save_access_token(name, **TOKEN, expires_at=expires_at)
    await store.save_refresh_token(name, **TOKEN, expires_at=expires_at)


async def _read(store, name):
    return [
        await store.get_auth_code(name),
        await store.get_access_token(name),
        await store.get_refresh_token(name),
    ]


def _rows(db):
    return [db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in TABLES]


async def test_lookup_does_not_wait_for_a_writer(store, other):
    await _save(store, "good")
    other("BEGIN IMMEDIATE")
    started = time.monotonic()
    found = await _read(store, "good")
    assert [(r.client_id, r.scopes, r.user_email) for r in found] == [
        ("client-1", ["a", "b"], "alice@acme.com")
    ] * 3
    assert time.monotonic() - started < 3


async def test_saving_does_not_wait_for_a_reader(store, other):
    await _save(store, "good")
    other("BEGIN", "SELECT * FROM oauth_access_tokens")
    await _save(store, "new")
    assert all(await _read(store, "new"))


async def test_file_in_the_old_journal_mode_is_taken_over(store, other, path):
    engine = create_engine(f"sqlite:///{path}")
    oauth_store.metadata.create_all(engine)
    engine.dispose()
    assert other().execute("PRAGMA journal_mode").fetchone() == ("delete",)
    await _save(store, "good")
    assert other().execute("PRAGMA journal_mode").fetchone() == ("wal",)


async def test_store_starts_while_the_file_is_in_use(store, other, path):
    engine = create_engine(f"sqlite:///{path}")
    oauth_store.metadata.create_all(engine)
    engine.dispose()
    other("BEGIN IMMEDIATE")
    assert await store.get_access_token("nope") is None


async def test_expired_rows_are_hidden_at_once_and_purged_by_the_next_save(
    store, other, monkeypatch
):
    await _save(store, "over", time.time() + 60)
    assert all(await _read(store, "over"))
    now = time.time() + 61
    monkeypatch.setattr(oauth_store.time, "time", lambda: now)

    assert await _read(store, "over") == [None] * 3
    assert _rows(other()) == [1, 1, 1]
    await store.save_access_token("for good", **TOKEN, expires_at=None)
    await _save(store, "good")
    assert _rows(other()) == [1, 2, 1]
    assert all(await _read(store, "good"))
    assert (await store.get_access_token("for good")).expires_at is None


async def test_store_errors_do_not_name_the_values(store, other):
    await _save(store, "good")
    for table in ("oauth_clients", *TABLES):
        other(
            f"CREATE TRIGGER no_{table} BEFORE INSERT ON {table} "
            "BEGIN SELECT RAISE(ABORT, 'not now'); END"
        )
    client = OAuthClientInformationFull(
        client_id="client-1", client_secret="SECRET", redirect_uris=[CODE["redirect_uri"]]
    )
    for failing in (
        store.save_client(client),
        store.save_auth_code("new", **CODE, expires_at=LATER),
        store.save_access_token("new", **TOKEN, expires_at=LATER),
    ):
        with pytest.raises(SQLAlchemyError) as caught:
            await failing
        said = "".join(traceback.format_exception(caught.value))
        assert "not now" in said
        for value in ("SECRET", "alice@", "chat.example.com", oauth_store._hash("new")):
            assert value not in said


async def test_identity_store_errors_do_not_name_the_values(other, path):
    bridge = identity_bridge.CogneeIdentityBridge(
        api_url="http://api", jwt_secret="x" * 32, store_dsn=f"sqlite+aiosqlite:///{path}"
    )
    try:
        await bridge._store_put("bob@acme.com", "user-1")
        table = identity_bridge._IdentityMapping.__tablename__
        other(
            f"CREATE TRIGGER no_mapping BEFORE INSERT ON {table} "
            "BEGIN SELECT RAISE(ABORT, 'not now'); END"
        )
        # The traceback quotes this line, so the values must not stand in it.
        email, user_id = "alice@acme.com", "user-2"
        with pytest.raises(SQLAlchemyError) as caught:
            await bridge._store_put(email, user_id)
        said = "".join(traceback.format_exception(caught.value))
        assert "not now" in said
        assert "alice@" not in said and "user-2" not in said
    finally:
        await bridge._engine.dispose()
