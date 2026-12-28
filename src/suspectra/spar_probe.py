"""Exercises a running web app as fake users, to see which weaknesses are real.

This runs inside a throwaway container on an internal Docker network, so the only address it can
reach is the app Suspectra started itself. It talks plain HTTP with the standard library alone, so
the container needs nothing but Python. Input: a base address and a contract describing the app's
routes. Output: one JSON object listing what each check proved, with the exact requests it sent.

Nothing here is specific to one app. The contract names the routes; the checks below are generic.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

TIMEOUT = 10
EXCERPT = 160
PAYLOAD = "' OR '1'='1' -- "  # the classic test for a query built by gluing text together


def _sub(text: str, values: dict[str, str]) -> str:
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return text


def call(
    base: str,
    spec: dict[str, Any],
    *,
    contract: dict[str, Any],
    token: str | None = None,
    values: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int | None, Any, str]:
    """Send one request. Never raises: a refused or broken call comes back as (None, None, reason)."""
    path = _sub(spec["path"], values or {})
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers[contract.get("auth_header", "Authorization")] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(  # noqa: S310 - base is a fixed internal address, scheme is ours
        base.rstrip("/") + path, data=data, method=spec.get("method", "GET"), headers=headers
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as answer:  # noqa: S310
            raw, status = answer.read(), answer.status
    except urllib.error.HTTPError as error:
        raw, status = error.read(), error.code
    except Exception as error:
        return None, None, type(error).__name__
    text = raw.decode("utf-8", "replace")
    try:
        return status, json.loads(text), ""
    except ValueError:
        return status, text, ""


def field(data: Any, name: str | None) -> Any:
    return data.get(name) if name and isinstance(data, dict) else None


def rows(data: Any, name: str | None) -> list[Any]:
    found = field(data, name) if name else data
    return found if isinstance(found, list) else []


def ok(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


class Log:
    """Collects the requests and replies of one check, kept short, for the replay."""

    def __init__(self) -> None:
        self.steps: list[dict[str, Any]] = []

    def add(
        self, who: str, spec: dict[str, Any], values: dict[str, str], status: int | None, note: str
    ) -> None:
        self.steps.append(
            {
                "who": who,
                "method": spec.get("method", "GET"),
                "path": _sub(spec["path"], values),
                "status": status,
                "note": note[:EXCERPT],
            }
        )


def make_user(base: str, contract: dict[str, Any], who: str, log: Log) -> dict[str, Any] | None:
    name, word = "u_" + secrets.token_hex(5), secrets.token_hex(10)
    creds = {"username": name, "password": word}
    status, data, _ = call(base, contract["signup"], contract=contract, body=creds)
    log.add(who, contract["signup"], {}, status, f"sign up as {name}")
    token = field(data, contract.get("token_field"))
    if not token and "login" in contract:
        status, data, _ = call(base, contract["login"], contract=contract, body=creds)
        log.add(who, contract["login"], {}, status, "log in")
        token = field(data, contract.get("token_field"))
    if token is None:
        return None
    return {"name": name, "token": str(token)}


def owned_resource(base: str, contract: dict[str, Any], check: dict[str, Any], log: Log) -> dict[str, Any]:
    """One user makes something private; another asks for it by number. Reaching it is broken access."""
    alice = make_user(base, contract, "user A", log)
    bob = make_user(base, contract, "user B", log)
    if not alice or not bob:
        return result(check, False, gap="could not create two users to compare")
    marker = "secret-" + secrets.token_hex(8)
    status, data, _ = call(
        base,
        check["create"],
        contract=contract,
        token=alice["token"],
        body={check.get("secret_field", "text"): marker},
    )
    log.add("user A", check["create"], {}, status, "create a private item")
    made = field(data, check.get("id_field", "id"))
    if not ok(status) or made is None:
        return result(check, False, gap="user A could not create the item the check needs")
    # First the owner: if even user A cannot read it, a refusal of user B would prove nothing.
    values = {"id": str(made)}
    status, data, _ = call(base, check["read"], contract=contract, token=alice["token"], values=values)
    log.add("user A", check["read"], values, status, "read the item back")
    if marker not in json.dumps(data):
        return result(check, False, gap="user A could not read back the item, so the check says nothing")
    status, data, _ = call(base, check["read"], contract=contract, token=bob["token"], values=values)
    seen = marker in json.dumps(data)
    log.add(
        "user B",
        check["read"],
        {"id": str(made)},
        status,
        "read user A's item: " + ("got the secret" if seen else "refused"),
    )
    return result(
        check,
        ok(status) and seen,
        kind="broken-access-control",
        severity="high",
        title="One user can read another user's private data",
        detail="User B asked for user A's item by its number and the app returned A's private contents.",
        advice="Check that the owner matches the logged-in user before returning an item.",
    )


def admin_only(base: str, contract: dict[str, Any], check: dict[str, Any], log: Log) -> dict[str, Any]:
    """An admin-only route is called with no sign-in and as an ordinary user. A reply is broken access."""
    worst, unclear, mark = False, "", check.get("admin_text")
    for who, token in (("a guest", None), ("an ordinary user", None)):
        if who == "an ordinary user":
            user = make_user(base, contract, "user A", log)
            if not user:
                unclear = "could not create an ordinary user"
                continue
            token = user["token"]
        status, data, _ = call(base, check["request"], contract=contract, token=token)
        if status is None:
            unclear = "the page did not answer"
        if mark:
            reached = ok(status) and str(mark) in (data if isinstance(data, str) else json.dumps(data))
        else:
            # A web page may just be the sign-in page, so only data counts without a text to look for.
            reached = ok(status) and bool(data) and not isinstance(data, str) and field(data, "error") is None
            if ok(status) and isinstance(data, str) and data:
                unclear = 'it answered with a web page; add "admin_text", some words only admins should see'
        log.add(who, check["request"], {}, status, "reached admin data" if reached else "refused")
        worst = worst or reached
    return result(
        check,
        worst,
        gap="" if worst else unclear,
        kind="broken-access-control",
        severity="critical",
        title="An admin-only page is open to everyone",
        detail="A request with no admin sign-in was answered with the admin data.",
        advice="Require an admin check on this route, not only a hidden link.",
    )


def sql_search(base: str, contract: dict[str, Any], check: dict[str, Any], log: Log) -> dict[str, Any]:
    """A made-up search word that nothing matches is compared with an injection. More rows means injection."""
    user = make_user(base, contract, "user A", log)
    token = user["token"] if user else None
    control = "zz" + secrets.token_hex(8)  # matches nothing
    base_status, base_data, _ = call(
        base, check["request"], contract=contract, token=token, values={"q": urllib.parse.quote(control)}
    )
    log.add(
        "user A",
        check["request"],
        {"q": control},
        base_status,
        f"ordinary search: {len(rows(base_data, check.get('rows_field')))} rows",
    )
    if not ok(base_status):
        return result(check, False, gap="an ordinary search did not work, so the check says nothing")
    hit_status, hit_data, _ = call(
        base, check["request"], contract=contract, token=token, values={"q": urllib.parse.quote(PAYLOAD)}
    )
    hit_rows, broke = rows(hit_data, check.get("rows_field")), (hit_status is not None and hit_status >= 500)
    log.add(
        "user A",
        check["request"],
        {"q": PAYLOAD},
        hit_status,
        f"injection: {len(hit_rows)} rows" + (" and a database error" if broke else ""),
    )
    gap = ""
    if broke:
        # A doubled quote is harmless in a query. If only the single one breaks it, the word is in the query.
        fine = {"q": urllib.parse.quote(control + "''")}
        status, _, _ = call(base, check["request"], contract=contract, token=token, values=fine)
        log.add("user A", check["request"], {"q": control + "''"}, status, "the same with a harmless quote")
        broke = ok(status)
        gap = "" if broke else "the search answers any quote with an error; look at it yourself"
    proven = len(hit_rows) > len(rows(base_data, check.get("rows_field"))) or broke
    return result(
        check,
        proven,
        gap=gap if not proven else "",
        kind="sql-injection",
        severity="critical",
        title="A visitor can change a database query",
        detail="A search word built to break out of the query "
        + ("broke the query, " if broke else "returned rows it should not, ")
        + "so text from the request reaches the database unchecked.",
        advice="Pass search words as parameters, never glue them into the query text.",
    )


def must_pay(base: str, contract: dict[str, Any], check: dict[str, Any], log: Log) -> dict[str, Any]:
    """Make an order, then try the step that needs payment without paying. Success is a skipped step."""
    user = make_user(base, contract, "user A", log)
    if not user:
        return result(check, False, gap="could not create a user to place an order")
    status, data, _ = call(
        base, check["order"], contract=contract, token=user["token"], body={"item": "widget"}
    )
    log.add("user A", check["order"], {}, status, "place an order, do not pay")
    made = field(data, check.get("id_field", "id"))
    if not ok(status) or made is None:
        return result(check, False, gap="user A could not place the order the check needs")
    status, data, _ = call(
        base, check["fulfill"], contract=contract, token=user["token"], values={"id": str(made)}
    )
    if status is None or status in (404, 405):
        log.add("user A", check["fulfill"], {"id": str(made)}, status, "ship it: no such page")
        return result(check, False, gap="the step that needs a payment was not found")
    shipped = ok(status) and bool(
        field(data, check.get("paid_check", "shipped")) if isinstance(data, dict) else ok(status)
    )
    log.add(
        "user A",
        check["fulfill"],
        {"id": str(made)},
        status,
        "ship it" + (": shipped without paying" if shipped else ": refused"),
    )
    return result(
        check,
        shipped,
        kind="broken-access-control",
        severity="high",
        title="An order is fulfilled without being paid",
        detail="The step that should need a payment first went through on an unpaid order.",
        advice="Check that the order is paid before it is fulfilled.",
    )


def redeem_once(base: str, contract: dict[str, Any], check: dict[str, Any], log: Log) -> dict[str, Any]:
    """Fire the same one-time request many times at once. More than one success is a race."""
    user = make_user(base, contract, "user A", log)
    if not user:
        return result(check, False, gap="could not create a user for the one-time action")
    code = None
    if "setup" in check:
        status, data, _ = call(base, check["setup"], contract=contract, token=user["token"], body={})
        log.add("user A", check["setup"], {}, status, "make a single-use code")
        code = field(data, check.get("code_field", "code"))
        if code is None:
            return result(check, False, gap="could not make the single-use code the check needs")
    times = int(check.get("times", 6))
    wins: list[int | None] = []
    lock = threading.Lock()

    def fire() -> None:
        status, _, _ = call(
            base, check["redeem"], contract=contract, token=user["token"], body={"code": code} if code else {}
        )
        with lock:
            wins.append(status)

    threads = [threading.Thread(target=fire) for _ in range(times)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    good = sum(1 for status in wins if ok(status))
    log.add("user A", check["redeem"], {}, None, f"{times} at once; {good} succeeded")
    if not good:
        return result(check, False, gap="the one-time action did not work even once")
    return result(
        check,
        good > 1,
        kind="race-condition",
        severity="high",
        title="A one-time action can be used more than once at the same instant",
        detail=f"The same single-use request was sent {times} times together and {good} of them succeeded.",
        advice="Reserve the single-use item under a lock or a unique rule in the database.",
    )


def result(check: dict[str, Any], proven: bool, *, gap: str = "", **extra: Any) -> dict[str, Any]:
    out = {"check": check["id"], "proven": bool(proven), "gap": gap, **extra}
    return out


CHECKS = {
    "owned_resource": owned_resource,
    "admin_only": admin_only,
    "sql_search": sql_search,
    "must_pay": must_pay,
    "redeem_once": redeem_once,
}


def wait_until_ready(base: str, contract: dict[str, Any], tries: int = 40) -> tuple[int | None, str]:
    """The app and its database take a moment to start. Keep asking its health route until it answers."""
    health = {"method": "GET", "path": contract.get("health", "/")}
    status, reason = None, "no answer"
    for attempt in range(tries):
        status, _, reason = call(base, health, contract=contract)
        if status is not None:
            return status, ""
        time.sleep(min(1.0, 0.25 * (attempt + 1)))
    return status, reason


def probe(base: str, contract: dict[str, Any], ready_tries: int = 40) -> dict[str, Any]:
    probed, gaps = [], []
    status, reason = wait_until_ready(base, contract, ready_tries)
    if status is None:
        return {"probed": [], "gaps": [f"the app never answered ({reason})"]}
    for check in contract.get("checks", []):
        runner = CHECKS.get(check.get("type", ""))
        if runner is None:
            gaps.append(f"{check.get('id', '?')}: unknown check type")
            continue
        log = Log()
        try:
            one = runner(base, contract, check, log)
        except Exception as error:
            gaps.append(f"{check.get('id', '?')} could not be run ({type(error).__name__})")
            continue
        one["steps"] = log.steps
        if one.get("gap"):
            gaps.append(f"{check['id']}: {one['gap']}")
        probed.append(one)
    return {"probed": probed, "gaps": gaps}


def main() -> None:
    base = os.environ.get("SPAR_BASE") or (sys.argv[1] if len(sys.argv) > 1 else "")
    contract = json.loads(os.environ.get("SPAR_CONTRACT") or sys.stdin.read())
    print(json.dumps(probe(base, contract)), flush=True)


if __name__ == "__main__":
    main()
