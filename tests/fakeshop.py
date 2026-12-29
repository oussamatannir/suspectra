"""A small, genuinely vulnerable web app used to test the prober without Docker.

It has two modes. "holes" has real weaknesses: it reads any user's note, opens admin data to everyone,
builds its search query by gluing text together, ships unpaid orders, and lets a coupon be used twice at
once. "fixed" is the same app with each of those closed. The real Node practice shop mirrors this exactly.

It is backed by SQLite, so the SQL-injection weakness is real, not pretend. For tests only.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

CONTRACT = {
    "health": "/health",
    "signup": {"method": "POST", "path": "/signup"},
    "login": {"method": "POST", "path": "/login"},
    "token_field": "token",
    "checks": [
        {
            "id": "notes-idor",
            "type": "owned_resource",
            "create": {"method": "POST", "path": "/notes"},
            "id_field": "id",
            "secret_field": "text",
            "read": {"method": "GET", "path": "/notes/{id}"},
        },
        {
            "id": "admin-open",
            "type": "admin_only",
            "admin_text": "users",
            "request": {"method": "GET", "path": "/admin/users"},
        },
        {
            "id": "search-sqli",
            "type": "sql_search",
            "request": {"method": "GET", "path": "/search?q={q}"},
            "rows_field": "items",
            "finds": "widget",
        },
        {
            "id": "pay-skip",
            "type": "must_pay",
            "order": {"method": "POST", "path": "/orders"},
            "id_field": "id",
            "fulfill": {"method": "POST", "path": "/orders/{id}/ship"},
            "paid_check": "shipped",
        },
        {
            "id": "coupon-race",
            "type": "redeem_once",
            "setup": {"method": "POST", "path": "/coupons"},
            "code_field": "code",
            "redeem": {"method": "POST", "path": "/redeem"},
            "success_field": "ok",
            "times": 8,
        },
    ],
}


def _db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript(
        "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, token TEXT, admin INT DEFAULT 0);"
        "CREATE TABLE notes(id INTEGER PRIMARY KEY, owner INT, text TEXT);"
        "CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE orders(id INTEGER PRIMARY KEY, owner INT, paid INT DEFAULT 0, shipped INT DEFAULT 0);"
        "CREATE TABLE coupons(code TEXT PRIMARY KEY, used INT DEFAULT 0);"
    )
    for name in ("alpha widget", "beta gadget", "gamma gizmo"):
        db.execute("INSERT INTO products(name) VALUES (?)", (name,))
    db.commit()
    return db


def handler(mode: str) -> type[BaseHTTPRequestHandler]:
    db = _db()
    lock = threading.Lock()

    class Shop(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def body(self) -> dict[str, object]:
            length = int(self.headers.get("Content-Length") or 0)
            try:
                return json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return {}

        def send(self, status: int, data: object) -> None:
            raw = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def who(self) -> sqlite3.Row | None:
            token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
            if not token:
                return None
            with lock:
                row = db.execute("SELECT * FROM users WHERE token=?", (token,)).fetchone()
            return row

        def do_GET(self) -> None:
            self.route("GET")

        def do_POST(self) -> None:
            self.route("POST")

        def route(self, method: str) -> None:
            db.row_factory = sqlite3.Row
            parts = urlsplit(self.path)
            path = parts.path
            if path == "/health":
                return self.send(200, {"ok": True})
            if method == "POST" and path in ("/signup", "/login"):
                creds = self.body()
                token = secrets.token_hex(16)
                with lock:
                    db.execute("INSERT INTO users(name, token) VALUES (?, ?)", (creds.get("username"), token))
                    db.commit()
                return self.send(200, {"token": token})
            if method == "POST" and path == "/notes":
                user = self.who()
                if not user:
                    return self.send(401, {"error": "sign in"})
                with lock:
                    cur = db.execute(
                        "INSERT INTO notes(owner, text) VALUES (?, ?)", (user["id"], self.body().get("text"))
                    )
                    db.commit()
                return self.send(200, {"id": cur.lastrowid})
            if method == "GET" and path.startswith("/notes/"):
                user = self.who()
                if not user:
                    return self.send(401, {"error": "sign in"})
                note = db.execute("SELECT * FROM notes WHERE id=?", (path.split("/")[-1],)).fetchone()
                if not note:
                    return self.send(404, {"error": "no such note"})
                if mode == "fixed" and note["owner"] != user["id"]:
                    return self.send(
                        403, {"error": "not your note"}
                    )  # HOLE: this check is missing in "holes"
                return self.send(200, {"id": note["id"], "text": note["text"]})
            if method == "GET" and path == "/admin/users":
                user = self.who()
                if mode == "fixed" and not (user and user["admin"]):
                    return self.send(403, {"error": "admins only"})  # HOLE: "holes" lets anyone in
                names = [row["name"] for row in db.execute("SELECT name FROM users")]
                return self.send(200, {"users": names})
            if method == "GET" and path == "/search":
                term = (parse_qs(parts.query).get("q") or [""])[0]
                if mode == "fixed":
                    found = db.execute(
                        "SELECT id, name FROM products WHERE name LIKE ?", (f"%{term}%",)
                    ).fetchall()
                else:  # HOLE: the search word is glued straight into the query
                    found = db.execute(f"SELECT id, name FROM products WHERE name LIKE '%{term}%'").fetchall()
                return self.send(200, {"items": [dict(row) for row in found]})
            if method == "POST" and path == "/orders":
                user = self.who()
                if not user:
                    return self.send(401, {"error": "sign in"})
                with lock:
                    cur = db.execute("INSERT INTO orders(owner) VALUES (?)", (user["id"],))
                    db.commit()
                return self.send(200, {"id": cur.lastrowid, "status": "new"})
            if method == "POST" and path.startswith("/orders/") and path.endswith("/ship"):
                user = self.who()
                if not user:
                    return self.send(401, {"error": "sign in"})
                oid = path.split("/")[2]
                order = db.execute(
                    "SELECT * FROM orders WHERE id=? AND owner=?", (oid, user["id"])
                ).fetchone()
                if not order:
                    return self.send(404, {"error": "no such order"})
                if mode == "fixed" and not order["paid"]:
                    return self.send(
                        402, {"shipped": False, "error": "pay first"}
                    )  # HOLE: "holes" ships anyway
                with lock:
                    db.execute("UPDATE orders SET shipped=1 WHERE id=?", (oid,))
                    db.commit()
                return self.send(200, {"shipped": True})
            if method == "POST" and path == "/coupons":
                if not self.who():
                    return self.send(401, {"error": "sign in"})
                code = secrets.token_hex(6)
                with lock:
                    db.execute("INSERT INTO coupons(code) VALUES (?)", (code,))
                    db.commit()
                return self.send(200, {"code": code})
            if method == "POST" and path == "/redeem":
                if not self.who():
                    return self.send(401, {"error": "sign in"})
                code = str(self.body().get("code"))
                if mode == "fixed":  # one atomic update: only the first caller changes a row
                    with lock:
                        cur = db.execute("UPDATE coupons SET used=1 WHERE code=? AND used=0", (code,))
                        db.commit()
                    return self.send(200 if cur.rowcount == 1 else 409, {"ok": cur.rowcount == 1})
                # HOLE: read, pause, then write, with no lock, so many callers all see "unused"
                used = db.execute("SELECT used FROM coupons WHERE code=?", (code,)).fetchone()
                if not used or used["used"]:
                    return self.send(409, {"ok": False})
                time.sleep(0.03)
                db.execute("UPDATE coupons SET used=1 WHERE code=?", (code,))
                db.commit()
                return self.send(200, {"ok": True})
            return self.send(404, {"error": "no such route"})

    return Shop


@contextmanager
def running(mode: str) -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(mode))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
