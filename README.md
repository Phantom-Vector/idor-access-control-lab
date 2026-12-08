# Mini-Shop Lab — API + JS Frontend Edition

> ⚠️ **Educational lab only.** This application contains an intentional
> security vulnerability (IDOR / Broken Access Control), built for a
> cybersecurity training capstone project. Do not deploy it publicly,
> use real personal data in it, or reuse its vulnerable code pattern in
> production.

A small web app built for the Tech4Youth capstone, with a **separate
backend API and JavaScript frontend**, to demonstrate an IDOR (Insecure
Direct Object Reference) vulnerability — the same class of flaw found
earlier while testing OWASP Juice Shop's `/rest/basket/{id}` and
`/api/Users/{id}` endpoints. Full findings writeup: [FINDINGS.md](FINDINGS.md).

## Architecture

| Layer | File(s) | Role |
|---|---|---|
| **Backend** | `app.py` | A Flask REST API. Handles login, issues JSON Web Tokens (JWT), and serves order data as JSON. This is where the vulnerability and the fix live. |
| **Frontend** | `static/index.html`, `static/app.js` | A plain HTML + JavaScript page. Calls the backend using `fetch()`, stores the JWT in a JavaScript variable, and renders the UI — the same pattern Juice Shop's own frontend uses against its REST API. |

The frontend is served by the same Flask process (from the `static/`
folder) so everything runs on one port with no CORS configuration
needed. The frontend and backend are still fully separate: the frontend
never touches the in-memory data directly, it only ever talks to the
backend through HTTP requests to `/api/...` endpoints, exactly like a
real single-page app would.

## Requirements
- Python 3

## Run it
```
git clone <your-repo-url>
cd vuln-lab-api
pip install -r requirements.txt
python3 app.py
```
(add `--break-system-packages` to the pip command if your system blocks
global installs, e.g. on Kali — or use a virtual environment:
`python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt`)
Open http://127.0.0.1:5000 in your browser.

## Lab accounts
| Username | Password      |
|----------|---------------|
| tester1  | Password123!  |
| tester2  | Password456!  |

Each account owns exactly one order (tester1 → order 1, tester2 → order 2).

## API endpoints

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| POST | `/api/login` | No | Takes `{username, password}`, returns a JWT |
| GET | `/api/me` | Yes | Returns the logged-in user's id and username |
| GET | `/api/my-order` | Yes | Returns the logged-in user's own order |
| GET | `/api/orders/<id>` | Yes | Returns the order with that ID — **this is the vulnerable endpoint** |
| GET | `/api/mode` | No | Tells the frontend whether vuln or fixed mode is active (for the badge) |
| GET | `/api/lab-status` | No | Lab title, goal description, and solved state (for the banner) |
| POST | `/api/reset-lab` | No | Clears the solved flag so the exploit can be re-demonstrated |

Auth works the same way as Juice Shop: the frontend sends
`Authorization: Bearer <token>` on every request to a protected endpoint.

## Lab banner (PortSwigger Web Security Academy style)

The homepage shows a lab banner at the top, the same pattern used by
PortSwigger's Web Security Academy labs:

- **Category tag and title:** "ACCESS CONTROL" / "Broken Access Control:
  IDOR in order lookup"
- **Goal description:** states exactly what you need to do to solve it
- **Status indicator:** "NOT SOLVED" (grey) or "SOLVED" (green)

The "Solved" state is tracked **server-side** (`GET /api/lab-status`), not
just assumed by the frontend, so it only flips when the vulnerability is
genuinely exploited: an authenticated user successfully reads an order
they do not own. Viewing your own order never solves it. A green
"Congratulations, you solved the lab!" banner appears once solved, with a
**Reset lab state** link so you can re-demonstrate it (e.g. in front of
your tutor) without restarting the server.

## Demonstrating the vulnerability (through the UI)

1. Open the app. The lab banner shows **NOT SOLVED**.
2. Log in as **tester1**.
3. The dashboard shows your own order (ID 1) — fetched via `/api/my-order`.
   The banner is still **NOT SOLVED** at this point.
4. In the "View order" box, type `2` and click **View order**.
5. **This is the vulnerability:** you're authenticated as tester1, but the
   app displays tester2's order — item, amount, and shipping address —
   with `200 OK`, because the server never checks that you own order 2.
6. The banner immediately flips to **SOLVED** (green), with the
   congratulations message.
7. Click **Reset lab state**, then repeat steps 2–5 to show the result is
   reproducible, not a fluke.
8. Screenshots to take: the banner in NOT SOLVED state, the dashboard as
   tester1, the order-ID box with `2` entered, the result showing
   tester2's data, and the banner in SOLVED state.

## Demonstrating it with Burp Suite (optional, closer to your Juice Shop work)

Since this is a REST API with Bearer-token auth, you can test it exactly
the way you tested Juice Shop:

1. Proxy your browser through Burp and log in as tester1.
2. Find `GET /api/my-order` in Proxy > HTTP history, right-click → Send
   to Repeater.
3. Change the path to `GET /api/orders/2`, keep tester1's `Authorization`
   header, and click Send.
4. Observe the `200 OK` with tester2's data — the same finding, same
   method as before.

## The vulnerable code

In `app.py`:

```python
@app.route("/api/orders/<int:order_id>", methods=["GET"])
@require_auth
def get_order(order_id):
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "Order not found"}), 404

    if not VULN_MODE:
        # --- FIX: verify the logged-in user actually owns this order ---
        if order["owner_id"] != request.user["id"]:
            return jsonify({"error": "Forbidden: you do not own this order"}), 403

    return jsonify(order)
```

`@require_auth` only confirms the JWT is valid, i.e. *someone* is logged
in. It never checks that the logged-in user is the *owner* of the
specific order they're requesting. Any authenticated user can read any
order by changing the ID.

## Applying and demonstrating the fix

1. Stop the server (Ctrl+C).
2. In `app.py`, change:
   ```python
   VULN_MODE = True
   ```
   to:
   ```python
   VULN_MODE = False
   ```
3. Restart: `python3 app.py`
4. Log in as tester1, look up order `2` again.
5. **Expected result:** `403 Forbidden`, shown in the UI as an error, and
   confirmable with status `403` in the browser's Network tab or in Burp.
6. Confirm `1` (your own order) still works normally.

Set it back to `VULN_MODE = True` afterward if you want the app to
default back to its vulnerable state for re-demonstration.

## Mapping this to the report

| Section | What to write |
|---|---|
| Background/scenario | A small internal order-lookup API for a fictional shop, with a JS frontend; two synthetic users each with one private order |
| Scope | Only this local app at 127.0.0.1:5000; two lab accounts created for testing |
| Environment and tools | Flask + PyJWT backend, vanilla JS frontend, Burp Suite Community for traffic inspection |
| Methodology | Logged in via the UI (and/or Burp), inspected the JWT and API calls, enumerated order IDs, confirmed cross-user access, reproduced it, then verified the fix |
| Evidence | UI screenshots, and/or Burp request/response pairs, for both vulnerable and fixed modes |
| Impact | Confidentiality — any authenticated user can read any other user's order details by guessing sequential IDs |
| Severity | Medium–High: trivial to exploit, no special tools required, affects all records |
| Root cause | The API checks that a request is authenticated but not that the requester is authorized for that specific resource |
| Fix | Server-side ownership check comparing the resource's `owner_id` to the token's user ID before returning data |
| Broader recommendation | Apply the same check to every ID-based endpoint; consider non-sequential (UUID) IDs as defense in depth; keep JWT payloads minimal (this token only carries `sub`, `username`, `iat`, `exp` — no password data, unlike what you found in Juice Shop) |

## Notes

- JWTs here are signed with `HS256` and a hardcoded secret key — fine for
  a local lab, never for production.
- The token intentionally carries only `sub` (user ID), `username`,
  `iat`, and `exp` — a smaller, safer payload than the one you found in
  Juice Shop, which included the password hash. Worth mentioning in your
  report as a point of comparison.
- The frontend stores the token in a JavaScript variable (not
  `localStorage`), so it disappears on refresh. That's deliberate, to
  keep the demo simple — not a vulnerability by itself.
- Flask's built-in dev server is for local use only, never production.

## What I learned building this

Finding the IDOR in OWASP Juice Shop showed me *that* the vulnerability
existed. Building this app from scratch showed me *why*: the bug isn't
exotic, it's a single missing `if` statement comparing a resource's owner
to the logged-in user. Writing the vulnerable version and the fixed
version side by side made the difference between authentication
("is this a valid user?") and authorization ("is this user allowed to
access this specific thing?") concrete in a way that reading about it
never did.

I also hit a real compatibility bug while building it: the JWT library
rejected a token with a non-string `sub` claim on one Python/PyJWT
version combination but not another, which initially looked like the
access-control logic itself was broken. Tracing it back to the JWT
library's claim-type validation, rather than my authorization code, was
a useful reminder to isolate exactly which layer is failing before
assuming the security logic is at fault.
