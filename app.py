"""
Mini-Shop Lab (API + JS frontend edition)

A small Flask REST API, paired with a separate JavaScript frontend, built
for a cybersecurity capstone project. It demonstrates the same class of
vulnerability found while testing OWASP Juice Shop: a Broken Access
Control / IDOR (Insecure Direct Object Reference) issue, using JWT-based
authentication just like Juice Shop does.

Architecture:
  - This file (app.py) is the BACKEND: a JSON REST API. It also serves the
    static frontend files so everything runs from one process/port, with
    no separate server and no CORS setup needed.
  - static/index.html + static/app.js is the FRONTEND: a single page that
    calls the API with fetch() and renders the result with JavaScript,
    the same pattern Juice Shop's Angular frontend uses against its own
    REST API.

VULN_MODE controls the behaviour:
  VULN_MODE = True   -> GET /api/orders/<id> is vulnerable (no ownership check)
  VULN_MODE = True  -> GET /api/orders/<id> is fixed (ownership check applied)
"""

import datetime
from functools import wraps

import jwt
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, static_folder="static", static_url_path="")

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
app.config["SECRET_KEY"] = "capstone-lab-secret-key-change-me"  # fine for a local lab only
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_MINUTES = 60

# ---------------------------------------------------------------------------
# Toggle this to switch between vulnerable and fixed behaviour
# ---------------------------------------------------------------------------
VULN_MODE = True

# ---------------------------------------------------------------------------
# Lab metadata and solved-state (PortSwigger Web Security Academy style)
#
# PortSwigger labs state an exact goal and flip a "Solved" indicator only
# when that goal is genuinely achieved through the vulnerability, not just
# when the page loads. SOLVED is tracked server-side, since the server is
# the only party that can honestly confirm the exploit happened.
# ---------------------------------------------------------------------------
LAB_TITLE = "Broken Access Control: IDOR in order lookup"
LAB_CATEGORY = "Access Control"
LAB_DESCRIPTION = (
    "This lab's order-lookup endpoint does not check that the requested "
    "order belongs to the logged-in user. To solve the lab, log in as "
    "tester1 and retrieve the private order details belonging to tester2 "
    "(order ID 2) without ever using tester2's credentials."
)
SOLVED = False

# ---------------------------------------------------------------------------
# In-memory "database"
# ---------------------------------------------------------------------------
USERS = {
    1: {
        "id": 1,
        "username": "tester1",
        "password_hash": generate_password_hash("Password123!"),
    },
    2: {
        "id": 2,
        "username": "tester2",
        "password_hash": generate_password_hash("Password456!"),
    },
}

ORDERS = {
    1: {
        "id": 1,
        "owner_id": 1,
        "item": "Wireless Mouse",
        "amount": "NGN 8,500",
        "address": "12 Lab Street, Enugu",
    },
    2: {
        "id": 2,
        "owner_id": 2,
        "item": "Mechanical Keyboard",
        "amount": "NGN 42,000",
        "address": "7 Private Close, Enugu",
    },
}


def get_user_by_username(username):
    for u in USERS.values():
        if u["username"] == username:
            return u
    return None


def make_token(user):
    payload = {
        "sub": str(user["id"]),  # PyJWT requires 'sub' to be a string
        "username": user["username"],
        "iat": datetime.datetime.now(datetime.timezone.utc),
        "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=JWT_EXPIRY_MINUTES),
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm=JWT_ALGORITHM)


def decode_token(token):
    return jwt.decode(token, app.config["SECRET_KEY"], algorithms=[JWT_ALGORITHM])


def require_auth(f):
    """Decorator: reads 'Authorization: Bearer <token>', attaches request.user."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or malformed Authorization header"}), 401
        token = auth_header.split(" ", 1)[1]
        try:
            payload = decode_token(token)
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401

        user = USERS.get(int(payload.get("sub")))  # convert back to int to match USERS keys
        if not user:
            return jsonify({"error": "User not found"}), 401

        request.user = user
        return f(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Frontend (static files)
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    user = get_user_by_username(username)
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid username or password"}), 401

    token = make_token(user)
    return jsonify({
        "token": token,
        "user": {"id": user["id"], "username": user["username"]},
    })


@app.route("/api/me", methods=["GET"])
@require_auth
def me():
    u = request.user
    return jsonify({"id": u["id"], "username": u["username"]})


@app.route("/api/my-order", methods=["GET"])
@require_auth
def my_order():
    order = next((o for o in ORDERS.values() if o["owner_id"] == request.user["id"]), None)
    if not order:
        return jsonify({"error": "No order found"}), 404
    return jsonify(order)


@app.route("/api/orders/<int:order_id>", methods=["GET"])
@require_auth
def get_order(order_id):
    global SOLVED

    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "Order not found"}), 404

    is_cross_user_request = order["owner_id"] != request.user["id"]

    if not VULN_MODE:
        # --- FIX: verify the logged-in user actually owns this order ---
        if is_cross_user_request:
            return jsonify({"error": "Forbidden: you do not own this order"}), 403

    # VULN_MODE = True skips the check above entirely: any valid token
    # can read any order by incrementing the ID in the URL / fetch call.
    #
    # Lab is "solved" only when the vulnerability was genuinely exploited:
    # an authenticated user successfully read an order they do not own.
    if VULN_MODE and is_cross_user_request:
        SOLVED = True

    return jsonify(order)


@app.route("/api/mode", methods=["GET"])
def mode():
    """Lets the frontend show a VULNERABLE/FIXED badge without guessing."""
    return jsonify({"vuln_mode": VULN_MODE})


@app.route("/api/lab-status", methods=["GET"])
def lab_status():
    """PortSwigger-style lab banner data: title, goal, and solved state."""
    return jsonify({
        "title": LAB_TITLE,
        "category": LAB_CATEGORY,
        "description": LAB_DESCRIPTION,
        "solved": SOLVED,
    })


@app.route("/api/reset-lab", methods=["POST"])
def reset_lab():
    """Resets the solved flag, so you can re-demonstrate the exploit."""
    global SOLVED
    SOLVED = False
    return jsonify({"solved": SOLVED})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
