
import sys
from pathlib import Path
import asyncio
import pytest

ROOT = Path(__file__).resolve().parents[3]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

import server as server_mod
from fastapi.testclient import TestClient
from datetime import datetime, timezone

class AsyncCollection:
    def __init__(self):
        self._data = []

    async def find_one(self, filter):
        for doc in self._data:
            ok = True
            for k, v in filter.items():
                if doc.get(k) != v:
                    ok = False
                    break
            if ok:
                return dict(doc)
        return None

    async def insert_one(self, doc):
        self._data.append(dict(doc))
        class R: inserted_id = doc.get("id", None)
        return R()

    async def update_one(self, filter, update):
        doc = await self.find_one(filter)
        if not doc:
            class R: matched_count = 0
            return R()
        for k,v in update.get("$set", {}).items():
            doc[k] = v
        for i,d in enumerate(self._data):
            if d.get("id") == doc.get("id"):
                self._data[i] = doc
                break
        class R: matched_count = 1
        return R()

    async def find(self, filter=None):
        class Cursor:
            def __init__(self, data):
                self._data = data
            async def to_list(self, n):
                return [dict(d) for d in self._data]
        return Cursor(self._data)

    async def aggregate(self, pipeline):
        class Cursor:
            def __init__(self, data):
                self._data = data
            async def to_list(self, n):
                return [dict(d) for d in self._data]
        return Cursor(self._data)

class MockDB:
    def __init__(self):
        self.users = AsyncCollection()
        self.products = AsyncCollection()
        self.stock = AsyncCollection()
        self.laborers = AsyncCollection()
        self.labor_assignments = AsyncCollection()
        self.orders = AsyncCollection()
        self.refresh_tokens = AsyncCollection()

@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"

@pytest.fixture
def client():
    mock = MockDB()
    server_mod.db = mock

    pwd = "Pass@123"
    hashed = server_mod.pwd_context.hash(pwd)
    # seed admin, manager, worker
    users = [
        {"id":"u1","username":"admin","role":"ADMIN","password_hash":hashed,"created_at":datetime.utcnow().isoformat()},
        {"id":"u2","username":"manager","role":"MANAGER","password_hash":hashed,"created_at":datetime.utcnow().isoformat()},
        {"id":"u3","username":"worker","role":"WORKER","password_hash":hashed,"created_at":datetime.utcnow().isoformat()},
    ]
    for u in users:
        asyncio.get_event_loop().run_until_complete(mock.users.insert_one(u))

    return TestClient(server_mod.app)

@pytest.fixture
def creds_admin():
    return {"username":"admin","password":"Pass@123"}

@pytest.fixture
def creds_manager():
    return {"username":"manager","password":"Pass@123"}

@pytest.fixture
def creds_worker():
    return {"username":"worker","password":"Pass@123"}
