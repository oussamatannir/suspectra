# Sparring with your own app

`suspectra spar <folder>` builds your app, starts a private copy of it in Docker, signs up made-up users and
tries to break its rules. A hole is reported as **proven** only when it really worked, with every request
that was sent.

The copy runs in a closed Docker network. It cannot reach the internet or your computer, and nothing but the
prober can reach it. Everything is removed afterwards. It needs Docker 28 or newer.

## What the folder needs

1. A `Dockerfile` for the app. It is built without internet, so copy in what it needs, or build the image
   yourself first and name it as `"image"`.
2. A `suspectra.json` that describes the routes. Only paths are allowed, never whole addresses.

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

Optional fields: `id_field`, `secret_field`, `rows_field`, `paid_check`, `code_field`, `times`, and for
`admin_only` also `admin_text`: some words that only the admin page contains. Use it when the page is HTML,
because a sign-in page also answers "200 OK".

If a route does not work, the check is reported as "not checked", never as passed.

`tests/shop` is a small practice shop with all five holes. Try `suspectra spar tests/shop`, then change
`MODE` to `fixed` in its `suspectra.json` and run it again.
