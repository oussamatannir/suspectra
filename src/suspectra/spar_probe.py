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
import re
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
SIGN_IN = re.compile(r"(?i)(?:^|/)(?:log[-_]?[io]n|sign[-_]?in|auth|session/new)(?:[/.]|$)")


def _sub(text: str, values: dict[str, str]) -> str:
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return text


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any) -> None:
        return None


STAY = urllib.request.build_opener(_Stay)


def call(
    base: str,
    spec: dict[str, Any],
    *,
    contract: dict[str, Any],
    token: str | None = None,
    values: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    follow: bool = True,
) -> tuple[int | None, Any, str]:
    """Send one request. Never raises: a refused or broken call comes back as (None, None, reason).
    Without `follow`, an answer that sends the visitor elsewhere comes back with that address as its reason.
    """
    path = _sub(spec["path"], values or {})
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers[contract.get("auth_header", "Authorization")] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(  # noqa: S310 - base is a fixed internal address, scheme is ours
        base.rstrip("/") + path, data=data, method=spec.get("method", "GET"), headers=headers
    )
    try:
        with (urllib.request.urlopen if follow else STAY.open)(request, timeout=TIMEOUT) as answer:
            raw, status, sent_to = answer.read(), answer.status, ""
    except urllib.error.HTTPError as error:
        raw, status, sent_to = error.read(), error.code, str(error.headers.get("Location") or "")
    except Exception as error:
        return None, None, type(error).__name__
    text = raw.decode("utf-8", "replace")
    try:
        return status, json.loads(text), sent_to
    except ValueError:
        return status, text, sent_to


def field(data: Any, name: str | None) -> Any:
    return data.get(name) if name and isinstance(data, dict) else None


def holds(data: Any, words: Any) -> bool:
    return bool(words) and str(words) in (
        data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
    )


def no_answer(status: int | None) -> str:
    """Why this answer shows nothing about the rule being tested, or an empty string."""
    if status is None:
        return "the page did not answer"
    if status in (404, 405, 501):
        return f"the page does not exist ({status})"
    if status >= 500:
        return f"the page crashed ({status})"
    return "too many requests (429)" if status == 429 else ""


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
    # A 404 is a normal way to hide it: the owner has just opened the same address.
    unclear = "" if status == 404 else no_answer(status)
    if status == 401:
        unclear = "the app did not recognise user B"
    return result(
        check,
        seen,
        gap="" if seen or not unclear else f"{unclear}, so the check says nothing",
        kind="broken-access-control",
        severity="high",
        title="One user can read another user's private data",
        detail="User B asked for user A's item by its number and the app returned A's private contents.",
        advice="Check that the owner matches the logged-in user before returning an item.",
    )


def _refused(contract: dict[str, Any], check: dict[str, Any], status: int | None, data: Any, to: str) -> bool:
    """Only a clear no counts: a refusal code, a way to the sign-in page, or words the contract names."""
    if status in (401, 403) or holds(data, check.get("refused_text")):
        return True
    where = urllib.parse.urlsplit(to).path.lower()
    sign_in = str((contract.get("login") or {}).get("path", "")).lower()
    known = bool(sign_in) and where == sign_in
    return status is not None and 300 <= status < 400 and (known or bool(SIGN_IN.search(where)))


def token_works(base: str, contract: dict[str, Any], token: str, log: Log) -> bool:
    """Is a signed-in user treated differently from a guest anywhere? Without that, the contract may name the
    wrong field or header, and then every request was only a guest's."""
    for check in contract["checks"]:
        spec = check.get("create") or check.get("order")
        if not spec:
            continue
        body = {check.get("secret_field", "text"): "hello", "item": "widget"}
        known, _, _ = call(base, spec, contract=contract, token=token, body=body)
        guest, _, _ = call(base, spec, contract=contract, body=body, follow=False)
        log.add("user A", spec, {}, known, "does signing in work?")
        log.add("a guest", spec, {}, guest, "the same without signing in")
        if ok(known) and guest is not None and (guest in (401, 403) or 300 <= guest < 400):
            return True
    return False


def admin_only(base: str, contract: dict[str, Any], check: dict[str, Any], log: Log) -> dict[str, Any]:
    """An admin-only route is called with no sign-in and as an ordinary user. Neither may see it."""
    worst, unclear, answers = False, "", []
    for who, token in (("a guest", None), ("an ordinary user", None)):
        if who == "an ordinary user":
            user = make_user(base, contract, "user A", log)
            if not user:
                unclear = "could not create an ordinary user"
                continue
            token = user["token"]
        status, data, to = call(base, check["request"], contract=contract, token=token, follow=False)
        reached = ok(status) and holds(data, check.get("admin_text"))
        refused = not reached and _refused(contract, check, status, data, to)
        if not reached and not refused:
            unclear = no_answer(status) or (
                f"it answered {status}, which is neither the admin data nor a clear refusal; "
                'add "admin_text", words only admins should see, and "refused_text", words of the refusal'
            )
        note = "reached admin data" if reached else "refused" if refused else "unclear"
        log.add(who, check["request"], {}, status, note)
        worst = worst or reached
        answers.append((status, to, refused))
        can_show = any("create" in c or "order" in c for c in contract["checks"])
        if token and not worst and refused and (can_show or answers[0] == answers[-1] or status != 403):
            # Was this user signed in at all? If not, only a guest was refused.
            unclear = unclear or (
                ""
                if token_works(base, contract, token, log)
                else "the signed-in user was refused like a guest, or signing in could not be shown to work; "
                'check "auth_header" and "token_field", and add an "owned_resource" check, which shows it'
            )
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


def _joined(known: str, search: Any) -> str:
    """Cut the word in two and let the database join it again. This also works inside brackets, and when
    the app hides that a query broke. The control has the same letters and
    signs in an order that joins nothing."""
    middle = len(known) // 2
    one, two = known[:middle], known[middle:]
    signs = ("||", " ", "+")  # PostgreSQL and SQLite, MySQL, SQL Server
    for quote, sign in ((quote, sign) for quote in "'\"" for sign in signs):
        joined = f"{one}{quote}{sign}{quote}{two}"
        _, found = search(joined, "a word cut in two that only a database can join")
        if found:
            _, also = search(
                f"{one}{sign}{quote}{quote}{two}", "the same signs in an order that joins nothing"
            )
            return "" if also else "The search joined a word that was cut in two with database signs"
    return ""


def sql_search(base: str, contract: dict[str, Any], check: dict[str, Any], log: Log) -> dict[str, Any]:
    """Break out of the search word with a true and with a false condition. Both are the same kind of text,
    so only a database that carries out the condition can answer them differently."""
    user = make_user(base, contract, "user A", log)
    token = user["token"] if user else None
    name = check.get("rows_field")

    def search(word: str, note: str) -> tuple[int | None, int | None]:
        """The status, and the number of rows, or None when the answer holds no list."""
        values = {"q": urllib.parse.quote(word)}
        status, data, _ = call(base, check["request"], contract=contract, token=token, values=values)
        found = field(data, name) if name else data
        number = len(found) if isinstance(found, list) else None
        log.add("user A", check["request"], {"q": word}, status, f"{note}: {number or 0} rows")
        return status, number

    def nothing(why: str) -> dict[str, Any]:
        return result(check, False, gap=why)

    def hole(how: str) -> dict[str, Any]:
        return result(
            check,
            True,
            kind="sql-injection",
            severity="critical",
            title="A visitor can change a database query",
            detail=f"{how}, so text from the request reaches the database unchecked.",
            advice="Pass search words as parameters, never glue them into the query text.",
        )

    word = "zz" + secrets.token_hex(8)  # matches nothing
    status, base_rows = search(word, "ordinary search")
    if not ok(status):
        return nothing("an ordinary search did not work, so the check says nothing")
    if base_rows is None:
        where = f'has no list called "{name}"' if name else "is not a list"
        return nothing(f'the answer {where}; name the list of results as "rows_field"')
    lucky, statuses = False, []
    # Text, text inside brackets, both once more with double quotes, and a number.
    for closing in (f"{word}'", f"{word}')", f'{word}"', f'{word}")', "0"):
        differs = []
        for _ in range(2):  # twice, with new words, so that one lucky match proves nothing
            same, other = secrets.token_hex(4), secrets.token_hex(4)
            true_status, true_rows = search(f"{closing} OR '{same}'='{same}' -- ", "a condition that is true")
            false_status, false_rows = search(f"{closing} OR '{same}'='{other}' -- ", "one that is false")
            statuses += [true_status, false_status]
            differs.append(ok(true_status) and ok(false_status) and (true_rows or 0) > (false_rows or 0))
        if all(differs):
            return hole("The search carried out a condition that was hidden in the search word")
        lucky = lucky or any(differs)
    known = str(check.get("finds") or "")
    if len(known) > 1 and (how := _joined(known, search)):
        return hole(how)
    quote_status, _ = search(f"{word}'", "a single quote")
    if quote_status is not None and quote_status >= 500:
        # A doubled quote is harmless in a query, and " -- " hides the rest of it. When only the open quote
        # breaks the search, the word is inside a query.
        doubled, _ = search(f"{word}''", "a doubled quote")
        closed, _ = search(f"{word}' -- ", "a quote with the rest hidden")
        if ok(doubled) and ok(closed):
            return hole("A single quote broke the query, and hiding the rest of the query repaired it")
        return nothing("the search answers a quote with an error; look at it yourself")
    if lucky or not all(ok(status) for status in [*statuses, quote_status]):
        return nothing("the search did not give a clear answer to the test words; look at it yourself")
    if not known:
        return nothing(
            'add "finds", a word that finds something, so an empty list is not taken for a safe one'
        )
    _, found = search(known, "a word that must find something")
    if not found:
        return nothing(f'the word "{known}" found nothing, so the check says nothing')
    return result(check, False)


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
        base, check["fulfill"], contract=contract, token=user["token"], values={"id": str(made)}, follow=False
    )
    name = check.get("paid_check", "shipped")
    said = field(data, name)
    shipped = ok(status) and said is True
    refused = status in (402, 409) or (ok(status) and said is False) or holds(data, check.get("refused_text"))
    gap = no_answer(status)
    if ok(status) and not isinstance(said, bool):
        gap = f'the answer has no "{name}" that is true or false; name such a field as "paid_check"'
    elif not gap:
        gap = f'it answered {status}, which may have another reason; add "refused_text", words of the refusal'
    shown = "shipped without paying" if shipped else "refused" if refused else "unclear"
    log.add("user A", check["fulfill"], {"id": str(made)}, status, f"ship it: {shown}")
    return result(
        check,
        shipped,
        gap="" if shipped or refused else gap,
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
    name = check.get("success_field")
    answers: list[tuple[int | None, Any]] = []
    lock = threading.Lock()

    def fire() -> None:
        status, data, _ = call(
            base, check["redeem"], contract=contract, token=user["token"], body={"code": code} if code else {}
        )
        with lock:
            answers.append((status, field(data, name)))

    threads = [threading.Thread(target=fire) for _ in range(times)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    welcome = [said for status, said in answers if ok(status)]
    good = sum(said is True for said in welcome) if name else len(welcome)
    log.add("user A", check["redeem"], {}, None, f"{times} at once; {good} succeeded")
    gap = ""
    if name and not all(isinstance(said, bool) for said in welcome):
        gap = f'the answer has no "{name}" that is true or false; name such a field as "success_field"'
    elif not good:
        gap = "the one-time action did not work even once"
    elif good > 1 and not name:
        gap = (
            f"{good} of {times} answers were 200 OK, but that can also be a polite refusal; "
            'add "success_field", a field that is true only when it worked'
        )
    elif good == 1 and (why := next((w for w in (no_answer(s) for s, _ in answers) if w), "")):
        gap = f"some of the requests failed for another reason: {why}"
    return result(
        check,
        good > 1 and not gap,
        gap=gap,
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
