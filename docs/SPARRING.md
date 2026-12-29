# Sparring with your own app

`suspectra spar <folder>` builds your app, starts a private copy of it in Docker, signs up made-up users and
tries to break its rules. A hole is reported as **proven** only when it really worked, with every request
that was sent.

The running copy is in a closed Docker network. It cannot reach the internet or your computer, and nothing but
the prober can reach it. The containers, the network and the built image are removed afterwards. It needs
Docker 28 or newer.

**Building is less closed than running, so only spar with a Dockerfile you trust.** Docker downloads the images
that `FROM`, `COPY --from`, `RUN --mount=…,from=` and Docker's own `# syntax=` line name. The commands inside the build have no
internet.

![The report page of a practice shop: five proven problems, with the requests that opened the admin page.](media/report-sparring.png)

## What the folder needs

1. A `Dockerfile` for the app. Its commands have no internet, so copy in what the app needs, or build the
   image yourself first and name it as `"image"`. `ADD` is refused, because Docker would fetch an address for
   it: use `COPY`. An image named in `suspectra.json` must already be on your computer; Suspectra never
   downloads it.
2. A `suspectra.json` that describes the routes. Only paths are allowed, never whole addresses. A misspelled
   or unknown name is refused, so that a typing mistake cannot switch a check off.

```json
{
  "port": 3000,
  "health": "/health",
  "signup": {"method": "POST", "path": "/signup"},
  "login": {"method": "POST", "path": "/login"},
  "token_field": "token",
  "database": false,
  "env": {"NODE_ENV": "production"},
  "checks": [
    {
      "id": "notes",
      "type": "owned_resource",
      "create": {"method": "POST", "path": "/notes"},
      "secret_field": "text",
      "read": {"method": "GET", "path": "/notes/{id}"}
    }
  ]
}
```

Signing up and logging in send `{"username": ..., "password": ...}` as JSON. The answer must contain the
sign-in token in `token_field`. It is sent back as `Authorization: Bearer <token>`; `auth_header` changes the
name of that header.

With `"database": "postgres"` (also the default when it is left out) an empty PostgreSQL starts next to the
app at host `db`, user and database `app`. Pass its password on through `env` with `{{db_password}}`.

## The checks

| Type | What it tries | Routes it needs |
| --- | --- | --- |
| `owned_resource` | user B opens something private of user A | `create`, `read` with `{id}` |
| `admin_only` | a guest and an ordinary user open an admin page | `request` |
| `sql_search` | a search word that breaks out of the database query | `request` with `{q}` |
| `must_pay` | an order goes through without being paid | `order`, `fulfill` with `{id}` |
| `redeem_once` | one code is used many times at the same moment | `redeem`, and `setup` to make a code |

Many apps answer "200 OK" even when they refuse, and a new app has an empty database. These fields tell
Suspectra what a yes and a no look like in your app. Without them it says "not checked" when it cannot tell.

| Field | For | Meaning |
| --- | --- | --- |
| `admin_text` | `admin_only` | words that only the admin page contains. Needed to prove the hole |
| `refused_text` | `admin_only`, `must_pay` | words of the refusal, when the status does not say it: not 401 or 403 for `admin_only`, not 402 or 409 for `must_pay` |
| `rows_field` | `sql_search` | the list of results inside the answer |
| `finds` | `sql_search` | a word that finds something. Needed to pass, because an empty list proves nothing |
| `paid_check` | `must_pay` | a field that is true when the order went through (default `shipped`) |
| `success_field` | `redeem_once` | a field that is true only when the code was accepted. Needed to prove the hole |
| `code_field`, `times` | `redeem_once` | where the new code is in the answer, and how many uses at once (2 to 50) |
| `id_field`, `secret_field` | the others | where the number of the new item is, and the field for the private text |

`admin_only` also has to know that the ordinary user was really signed in. When that user is refused, Suspectra
tries the `create` or `order` route of another check with and without signing in. So keep an
`owned_resource` or `must_pay` check in the file.

`sql_search` tries text in single and double quotes, text inside brackets and numbers, in the forms PostgreSQL, SQLite, MySQL and SQL Server
use. Only SQLite was tried in the tests. It is not a full SQL injection test, so a pass means
"none of these ways worked".

A check passes only when the app clearly said no. A missing page, a crash or an unclear answer is reported as
"not checked".

`tests/shop` is a small practice shop with all five holes. Try `suspectra spar tests/shop`, then change
`MODE` to `fixed` in its `suspectra.json` and run it again.
