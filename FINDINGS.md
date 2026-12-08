# Findings Register — F-01: Broken Access Control (IDOR) in order lookup

> Part of the Tech4Youth Cybersecurity Operations capstone, Project 2
> (Web Application Security Assessment). This finding was originally
> identified while testing OWASP Juice Shop's `/rest/basket/{id}` and
> `/api/Users/{id}` endpoints, then isolated and reproduced in this
> purpose-built lab app. See [README.md](README.md) for how to run it.

> ⚠️ **This application is deliberately vulnerable by design.** It is a
> teaching lab, not a production service. `VULN_MODE = True` is the
> intentional default; the hardcoded JWT secret and unauthenticated
> `/api/reset-lab` endpoint are also intentional properties of the lab.
> Do not deploy this application anywhere reachable from a network you
> do not control.

| | |
|---|---|
| **Finding ID** | F-01 |
| **CWE** | CWE-639 — Authorization Bypass Through User-Controlled Key |
| **OWASP Top 10** | A01:2021 — Broken Access Control |
| **Severity** | Medium–High |
| **Status** | Confirmed, remediated (`VULN_MODE = False`) |

## Hypothesis

The order-lookup endpoint (`GET /api/orders/<id>`) authenticates the
requester via a JWT but does not verify that the requester **owns** the
specific order being requested. If true, any logged-in user could read
any other user's private order data by changing the ID in the URL.

## Test

1. Logged in as **tester1** via `POST /api/login`, obtaining a valid JWT.
2. Confirmed the token worked correctly against an endpoint requiring no
   special permission: requested `/api/my-order`, which correctly
   returned tester1's own order (ID 1).
3. Using the same tester1 token, sent `GET /api/orders/2` in Burp
   Repeater — order 2 is **tester2's** order, not tester1's.
4. Repeated the same request a second time after logging in again, to
   confirm the result was reproducible and not a one-off.
5. **Control test:** sent the same request with the `Authorization`
   header removed entirely, to confirm authentication is otherwise
   enforced on this endpoint.
6. **Post-fix verification:** set `VULN_MODE = False` in the server
   configuration and resent the identical request, to confirm a
   server-side ownership check would correctly block it.

## Observation

| Test | Request | Result |
|---|---|---|
| Baseline (own data) | `GET /api/my-order` with tester1's token | `200 OK` — returned tester1's own order |
| **Exploit** | `GET /api/orders/2` with tester1's token | `200 OK` — returned **tester2's** order: item "Mechanical Keyboard", amount NGN 42,000, address "7 Private Close, Enugu", `owner_id: 2` |
| Reproduction | Same request, repeated after a fresh login | `200 OK` — identical result |
| Control: no token | `GET /api/orders/2`, no `Authorization` header | `401 Unauthorized` — "Missing or malformed Authorization header" |
| Post-fix verification | Same exploit request, with `VULN_MODE = False` | `403 Forbidden` — "Forbidden: you do not own this order" |

The application correctly requires *some* valid token to reach the
endpoint, but never checks that the token's user matches the order's
owner.

## Verdict

**Confirmed finding.** Re-confirmed once more after a fresh login, with
before/after evidence showing the vulnerable and fixed states behave
differently in exactly the way the hypothesis predicted.

## Evidence

**Before — tester1's own dashboard (`ui-dashboard-tester1.png`):**

![tester1 dashboard](evidence/ui-dashboard-tester1.png)

**Exploit — tester1's token reads tester2's order (`200 OK`):**

![IDOR exploit in Burp Repeater](evidence/burp-idor-exploit.png)

**Control — no token, request correctly rejected (`401`):**

![No token, 401 Unauthorized](evidence/burp-no-token-401.png)

**Post-fix verification — cross-user request correctly blocked (`403`):**

![Fixed mode, 403 Forbidden](evidence/burp-fixed-403.png)

**Reproduced through the application UI, with the lab's solved-state
indicator confirming the exploit:**

![UI exploit result](evidence/ui-idor-result.png)
![Solved banner](evidence/ui-solved-banner.png)

Code reference: [`app.py`, `get_order()`](https://github.com/Phantom-Vector/idor-access-control-lab/blob/7a0234c54678ff35b4bce2c26d9a9ffbe7fa87e7/app.py)

## Impact

- **Confidentiality:** fully compromised. Any authenticated user can read
  any other user's private order data (purchased item, amount, shipping
  address) by guessing or incrementing a sequential order ID. No special
  tooling or elevated privilege is required.
- **Integrity / Availability:** not affected by this specific finding —
  the endpoint is read-only (`GET`), so no data can be modified or
  deleted through it.
- **Scale:** since order IDs are small sequential integers, an attacker
  could enumerate the entire order table simply by iterating
  `1, 2, 3, ...`.

## Severity

**Medium–High.** Low complexity to exploit (requires only a valid
account, no special skills), no rate limiting observed, and it exposes
personal data (shipping address) belonging to other users. Would be
rated High if the application held real customer data at scale; Medium
in this lab's limited two-user context.

## Root Cause

The endpoint's authorization logic checks *authentication* (is this a
valid, logged-in user?) but not *authorization* (is this specific user
allowed to access this specific resource?). This is the classic
IDOR / Broken Access Control pattern: trusting a client-supplied
identifier without a server-side ownership check.

## Recommended Fix

Add a server-side check comparing the resource's owner to the
authenticated user before returning any data:

```python
if order["owner_id"] != request.user["id"]:
    return jsonify({"error": "Forbidden: you do not own this order"}), 403
