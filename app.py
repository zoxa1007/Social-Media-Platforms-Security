"""
╔══════════════════════════════════════════════════════════════════╗
║       CYBERLAB — Unified Cybersecurity Education Dashboard      ║
║       Combines: API BOLA · Password Hashing · Phishing/2FA     ║
║       FOR EDUCATIONAL PURPOSES ONLY                             ║
╚══════════════════════════════════════════════════════════════════╝
"""

from flask import Flask, jsonify, request, render_template, redirect, url_for, flash, session
from functools import wraps
from datetime import datetime, timedelta, timezone
import jwt          # PyJWT
import hashlib
import os
import time
import secrets

# ─────────────────────────────────────────────────────────────────
# App Setup
# ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config["SECRET_KEY"] = "cyberlab-demo-secret-change-in-production"
app.config["JWT_EXPIRATION_MINUTES"] = 30

CREDENTIALS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captured_credentials.txt")

# ─────────────────────────────────────────────────────────────────
# HOME DASHBOARD
# ─────────────────────────────────────────────────────────────────

@app.route("/")
def home():
    return render_template("home.html")


@app.route("/compare/")
def compare():
    """Platform Security Comparison — Telegram vs Facebook."""
    return render_template("compare.html")


@app.route("/compare/telegram/")
def explore_telegram():
    """Telegram Security — Detailed Exploration."""
    return render_template("explore_telegram.html")


@app.route("/compare/meta/")
def explore_meta():
    """Meta / Facebook Security — Detailed Exploration."""
    return render_template("explore_meta.html")


# ══════════════════════════════════════════════════════════════════
# LAB 1 — API VULNERABILITY SIMULATION (BOLA)
# ══════════════════════════════════════════════════════════════════

API_USERS_DB = {
    1: {"id": 1, "name": "Alice Johnson",  "email": "alice.johnson@example.com",  "phone": "+1-555-0101", "username": "alice"},
    2: {"id": 2, "name": "Bob Williams",   "email": "bob.williams@example.com",   "phone": "+1-555-0102", "username": "bob"},
    3: {"id": 3, "name": "Carol Martinez", "email": "carol.martinez@example.com", "phone": "+1-555-0103", "username": "carol"},
    4: {"id": 4, "name": "Dave Brown",     "email": "dave.brown@example.com",     "phone": "+1-555-0104", "username": "dave"},
    5: {"id": 5, "name": "Eve Davis",      "email": "eve.davis@example.com",      "phone": "+1-555-0105", "username": "eve"},
}

API_CREDENTIALS = {
    "alice": "password123",
    "bob":   "password456",
    "carol": "password789",
    "dave":  "password000",
    "eve":   "password111",
}


def generate_api_token(user_id: int) -> str:
    payload = {
        "user_id": user_id,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=app.config["JWT_EXPIRATION_MINUTES"]),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or malformed Authorization header"}), 401
        token = auth_header.split(" ", 1)[1]
        try:
            data = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
            request.jwt_payload = data
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token has expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 403
        return f(*args, **kwargs)
    return decorated


@app.route("/api-lab/")
def api_lab_index():
    return render_template("api_lab/index.html")


@app.route("/api-lab/login", methods=["POST"])
def api_lab_login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    if not username or not password:
        return jsonify({"error": "Username and password are required"}), 400
    stored = API_CREDENTIALS.get(username)
    if stored is None or stored != password:
        return jsonify({"error": "Invalid credentials"}), 401
    user_id = next((uid for uid, u in API_USERS_DB.items() if u["username"] == username), None)
    if user_id is None:
        return jsonify({"error": "User not found"}), 404
    token = generate_api_token(user_id)
    return jsonify({"message": "Login successful", "token": token, "user_id": user_id})


@app.route("/api-lab/api/user/<int:user_id>", methods=["GET"])
def api_lab_vulnerable(user_id: int):
    """⚠️ VULNERABLE — No auth, anyone can enumerate user IDs."""
    user = API_USERS_DB.get(user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404
    return jsonify({
        "endpoint": "VULNERABLE (no auth)",
        "warning": "⚠️ This data was returned WITHOUT any authentication!",
        "data": {"id": user["id"], "name": user["name"], "email": user["email"], "phone": user["phone"]},
    })


@app.route("/api-lab/api/secure/user/<int:user_id>", methods=["GET"])
@token_required
def api_lab_secure(user_id: int):
    """🔒 SECURED — Requires valid JWT + authorization check."""
    token_user_id = request.jwt_payload["user_id"]

    # ── Authorization check: only allow access to your OWN data ──
    if token_user_id != user_id:
        return jsonify({
            "error": "403 Forbidden — Authorization failed",
            "message": (
                f"You are authenticated as user_id={token_user_id}, "
                f"but you requested user_id={user_id}. Access denied."
            ),
            "endpoint": "SECURED (JWT verified + Authorization enforced)",
        }), 403

    user = API_USERS_DB.get(user_id)
    if user is None:
        return jsonify({"error": "User not found"}), 404
    return jsonify({
        "endpoint": "SECURED (JWT verified + Authorization enforced)",
        "authenticated_as": f"user_id={token_user_id}",
        "data": {"id": user["id"], "name": user["name"], "email": user["email"], "phone": user["phone"]},
    })


# ══════════════════════════════════════════════════════════════════
# LAB 2 — PASSWORD SECURITY & HASHING SIMULATION
# ══════════════════════════════════════════════════════════════════

MOCK_USERS = [
    {"username": "alice_wonder", "password": "password123"},
    {"username": "bob_builder",  "password": "letmein"},
    {"username": "charlie_dev",  "password": "qwerty"},
    {"username": "diana_admin",  "password": "123456"},
    {"username": "eve_hacker",   "password": "iloveyou"},
]

ATTACK_DICTIONARY = [
    "password", "password123", "2427307", "123456789", "qwerty",
    "abc123", "letmein", "admin", "welcome", "monkey",
    "master", "dragon", "login", "iloveyou", "hello",
    "shadow", "sunshine", "trustno1", "football", "batman",
    "access", "flower", "charlie", "robert", "thomas",
]


def generate_salt(length=16):
    return os.urandom(length).hex()


def hash_password(password, salt):
    return hashlib.sha256((password + salt).encode("utf-8")).hexdigest()


def create_insecure_db(users):
    return {u["username"]: {"password": u["password"]} for u in users}


def create_hashed_db(users):
    """Hash without salt — vulnerable to rainbow table / dictionary attack."""
    db = {}
    for u in users:
        db[u["username"]] = {
            "hash": hashlib.sha256(u["password"].encode("utf-8")).hexdigest()
        }
    return db


def create_secure_db(users):
    """Hash with unique salt — protected against rainbow tables."""
    db = {}
    for u in users:
        salt = generate_salt()
        db[u["username"]] = {"salt": salt, "hash": hash_password(u["password"], salt)}
    return db


def dict_attack_insecure(db, dictionary):
    """Attack plain-text DB — direct comparison."""
    cracked, attempts = [], 0
    for username, record in db.items():
        for word in dictionary:
            attempts += 1
            if word == record["password"]:
                cracked.append({"username": username, "password": word})
                break
    return cracked, attempts


def dict_attack_hashed(db, dictionary):
    """Attack unsalted hash DB — hash each word and compare."""
    cracked, attempts = [], 0
    for username, record in db.items():
        for word in dictionary:
            attempts += 1
            if hashlib.sha256(word.encode("utf-8")).hexdigest() == record["hash"]:
                cracked.append({"username": username, "password": word})
                break
    return cracked, attempts


def dict_attack_salted_blind(db, dictionary):
    """Attack salted hash DB WITHOUT knowing salt — attacker fails."""
    attempts = 0
    cracked = []
    for username, record in db.items():
        for word in dictionary:
            attempts += 1
            # Attacker doesn't know the salt, so tries hash(word) directly
            if hashlib.sha256(word.encode("utf-8")).hexdigest() == record["hash"]:
                cracked.append({"username": username, "password": word})
                break
    return cracked, attempts


@app.route("/password-lab/")
def password_lab_index():
    insecure_db = create_insecure_db(MOCK_USERS)
    hashed_db   = create_hashed_db(MOCK_USERS)
    secure_db   = create_secure_db(MOCK_USERS)

    # Attack 1: plain-text
    t0 = time.perf_counter()
    cracked_i, attempts_i = dict_attack_insecure(insecure_db, ATTACK_DICTIONARY)
    time_i = time.perf_counter() - t0

    # Attack 2: unsalted hash
    t0 = time.perf_counter()
    cracked_h, attempts_h = dict_attack_hashed(hashed_db, ATTACK_DICTIONARY)
    time_h = time.perf_counter() - t0

    # Attack 3: salted hash (blind — attacker has no salt)
    t0 = time.perf_counter()
    cracked_s, attempts_s = dict_attack_salted_blind(secure_db, ATTACK_DICTIONARY)
    time_s = time.perf_counter() - t0

    insecure_rows = [
        {"username": u, "value": r["password"]} for u, r in insecure_db.items()
    ]
    hashed_rows = [
        {"username": u, "hash": r["hash"][:32] + "…"}
        for u, r in hashed_db.items()
    ]
    secure_rows = [
        {"username": u, "salt": r["salt"][:16] + "…", "hash": r["hash"][:32] + "…"}
        for u, r in secure_db.items()
    ]

    return render_template(
        "password_lab/index.html",
        insecure_rows=insecure_rows,
        hashed_rows=hashed_rows,
        secure_rows=secure_rows,
        cracked_insecure=cracked_i,
        cracked_hashed=cracked_h,
        cracked_secure=cracked_s,
        attempts_insecure=attempts_i,
        attempts_hashed=attempts_h,
        attempts_secure=attempts_s,
        time_insecure=f"{time_i:.5f}",
        time_hashed=f"{time_h:.5f}",
        time_secure=f"{time_s:.5f}",
        dict_size=len(ATTACK_DICTIONARY),
    )


@app.route("/password-lab/hash-demo", methods=["POST"])
def password_hash_demo():
    """Interactive demo: hash a password 3 ways and return results."""
    data = request.get_json(silent=True) or {}
    password = data.get("password", "").strip()
    if not password:
        return jsonify({"error": "Parol kiritilmadi!"}), 400

    # 1. Plain text
    plain = password

    # 2. SHA-256 (no salt)
    unsalted_hash = hashlib.sha256(password.encode("utf-8")).hexdigest()

    # 3. SHA-256 with random salt
    salt = generate_salt(16)
    salted_hash = hash_password(password, salt)

    # Check if in dictionary
    in_dictionary = password in ATTACK_DICTIONARY

    return jsonify({
        "password": plain,
        "unsalted_hash": unsalted_hash,
        "salt": salt,
        "salted_hash": salted_hash,
        "in_dictionary": in_dictionary,
        "dict_warning": f"⚠️ '{password}' found in dictionary — easily crackable!" if in_dictionary else f"✅ '{password}' not found in dictionary",
    })



# LAB 3 — PHISHING & 2FA SIMULATION
# ══════════════════════════════════════════════════════════════════

def save_credentials(username: str, password: str) -> str:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}]  Username: {username}  |  Password: {password}\n"
    with open(CREDENTIALS_FILE, "a") as f:
        f.write(entry)
    return timestamp


def read_credentials() -> list:
    entries = []
    if not os.path.exists(CREDENTIALS_FILE):
        return entries
    with open(CREDENTIALS_FILE, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ts_end   = line.index("]")
                timestamp = line[1:ts_end]
                rest     = line[ts_end + 1:]
                parts    = rest.split("|")
                username = parts[0].split("Username:")[1].strip()
                password = parts[1].split("Password:")[1].strip()
                entries.append({"timestamp": timestamp, "username": username, "password": password})
            except (ValueError, IndexError):
                continue
    return entries


@app.route("/phishing/")
def phishing_login():
    """Fake Instagram login page — 'bait' page."""
    return render_template("phishing/login.html")


@app.route("/phishing/login", methods=["POST"])
def phishing_capture():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()
    if not username or not password:
        flash("Please enter both username and password.", "error")
        return redirect(url_for("phishing_login"))
    timestamp = save_credentials(username, password)
    return render_template("phishing/captured.html",
                           username=username, password=password, timestamp=timestamp)


@app.route("/phishing/education")
def phishing_education():
    return render_template("phishing/twofa_education.html")


@app.route("/phishing/view-credentials")
def phishing_view_credentials():
    entries = read_credentials()
    return render_template("phishing/view_credentials.html", entries=entries)


# ══════════════════════════════════════════════════════════════════
# LAB 4 — TWO-FACTOR AUTHENTICATION (2FA) DEMO
# ══════════════════════════════════════════════════════════════════

TFA_USERS = {
    "admin": {"password": "admin123", "tfa_pin": "2427307"},
    "user":  {"password": "user456",  "tfa_pin": "654321"},
}

# Track failed 2FA attempts per session
tfa_failed_attempts = {}


@app.route("/twofa-lab/")
def twofa_lab_index():
    """2FA Demo Lab — compare unprotected vs 2FA-protected login."""
    return render_template("twofa_lab/index.html")


@app.route("/twofa-lab/login-unsafe", methods=["POST"])
def twofa_login_unsafe():
    """Login WITHOUT 2FA — goes straight in if password matches."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    user = TFA_USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"success": False, "error": "Invalid username or password!"}), 401
    return jsonify({
        "success": True,
        "message": f"✅ Welcome, {username}! You logged in without 2FA.",
        "warning": "⚠️ This system has no 2FA. If a hacker finds your password — they get instant access!",
        "user": username,
    })


@app.route("/twofa-lab/login-secure", methods=["POST"])
def twofa_login_secure():
    """Login WITH 2FA — Step 1: verify password, then ask for 2FA code."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    user = TFA_USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"success": False, "error": "Invalid username or password!"}), 401

    # Check if this user is currently locked out
    sid = request.remote_addr + ":" + username
    if tfa_failed_attempts.get(sid, 0) >= 3:
        return jsonify({
            "success": False,
            "locked": True,
            "error": "🔒 Access blocked! 3 incorrect 2FA codes entered.",
        }), 403

    # Password correct — need 2FA verification
    session["tfa_pending_user"] = username
    return jsonify({
        "success": True,
        "needs_2fa": True,
        "message": "Password correct! Now enter your 2FA code.",
        "remaining_attempts": 3 - tfa_failed_attempts.get(sid, 0),
    })


@app.route("/twofa-lab/verify-2fa", methods=["POST"])
def twofa_verify_2fa():
    """Step 2: Verify the 2FA PIN code. 3 attempts max."""
    data = request.get_json(silent=True) or {}
    code = data.get("code", "").strip()
    username = session.get("tfa_pending_user")

    if not username:
        return jsonify({"success": False, "error": "Please login first!"}), 400

    user = TFA_USERS.get(username)
    if not user:
        return jsonify({"success": False, "error": "User not found!"}), 404

    sid = request.remote_addr + ":" + username

    # Check lockout
    if tfa_failed_attempts.get(sid, 0) >= 3:
        session.pop("tfa_pending_user", None)
        return jsonify({
            "success": False,
            "locked": True,
            "error": "🔒 Access blocked! 3 incorrect 2FA codes entered. Refresh the page.",
        }), 403

    # Get the current PIN (may have been changed by user)
    current_pin = session.get(f"custom_pin_{username}", user["tfa_pin"])

    if code == current_pin:
        # Success — clear attempts and pending state
        tfa_failed_attempts.pop(sid, None)
        session.pop("tfa_pending_user", None)
        return jsonify({
            "success": True,
            "message": f"✅ 2FA verified! Welcome, {username}!",
            "detail": "🛡️ Your account is protected by 2FA. Even if your password is compromised, an attacker cannot access without the 2FA code.",
            "user": username,
        })
    else:
        # Wrong code — increment attempts
        tfa_failed_attempts[sid] = tfa_failed_attempts.get(sid, 0) + 1
        remaining = 3 - tfa_failed_attempts[sid]
        if remaining <= 0:
            session.pop("tfa_pending_user", None)
            return jsonify({
                "success": False,
                "locked": True,
                "error": "🔒 Access blocked! 3 incorrect 2FA codes entered.",
                "remaining": 0,
            }), 403
        return jsonify({
            "success": False,
            "error": f"❌ Wrong code! {remaining} attempt(s) remaining.",
            "remaining": remaining,
        }), 401


@app.route("/twofa-lab/set-pin", methods=["POST"])
def twofa_set_pin():
    """Allow user to change their 2FA PIN for the demo."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    new_pin = data.get("pin", "").strip()
    if not username or not new_pin:
        return jsonify({"success": False, "error": "Username and PIN are required!"}), 400
    if username not in TFA_USERS:
        return jsonify({"success": False, "error": "User not found!"}), 404
    if not new_pin.isdigit() or len(new_pin) < 4 or len(new_pin) > 8:
        return jsonify({"success": False, "error": "PIN must be 4-8 digits!"}), 400
    session[f"custom_pin_{username}"] = new_pin
    return jsonify({"success": True, "message": f"✅ 2FA PIN changed successfully!"})


@app.route("/twofa-lab/reset", methods=["POST"])
def twofa_reset():
    """Reset lockout for demo purposes."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    sid = request.remote_addr + ":" + username
    tfa_failed_attempts.pop(sid, None)
    session.pop("tfa_pending_user", None)
    return jsonify({"success": True, "message": "Lockout cleared. You can try again."})


# ══════════════════════════════════════════════════════════════════
# PHISHING LINK CHECKER
# ══════════════════════════════════════════════════════════════════

import re
from urllib.parse import urlparse

TRUSTED_DOMAINS = {
    "google.com": {"name": "Google", "category": "Search Engine", "desc": "Google search engine — the world's largest search platform."},
    "facebook.com": {"name": "Facebook", "category": "Social Media", "desc": "Meta's social networking platform."},
    "instagram.com": {"name": "Instagram", "category": "Social Media", "desc": "Photo and video sharing social network."},
    "twitter.com": {"name": "Twitter / X", "category": "Social Media", "desc": "Microblogging and social networking platform."},
    "x.com": {"name": "X (Twitter)", "category": "Social Media", "desc": "Twitter's rebrand — the X platform."},
    "telegram.org": {"name": "Telegram", "category": "Messaging", "desc": "Secure and fast messaging application."},
    "whatsapp.com": {"name": "WhatsApp", "category": "Messaging", "desc": "Meta's encrypted messaging application."},
    "github.com": {"name": "GitHub", "category": "Development", "desc": "Code hosting and collaboration platform for developers."},
    "youtube.com": {"name": "YouTube", "category": "Video", "desc": "The world's largest video platform."},
    "linkedin.com": {"name": "LinkedIn", "category": "Professional", "desc": "Professional networking and job search platform."},
    "amazon.com": {"name": "Amazon", "category": "E-Commerce", "desc": "The world's largest online marketplace."},
    "microsoft.com": {"name": "Microsoft", "category": "Technology", "desc": "Windows, Office, and Azure services."},
    "apple.com": {"name": "Apple", "category": "Technology", "desc": "iPhone, Mac, and other Apple products."},
    "wikipedia.org": {"name": "Wikipedia", "category": "Encyclopedia", "desc": "Free online encyclopedia."},
}

SUSPICIOUS_TLDS = [".xyz", ".tk", ".ml", ".ga", ".cf", ".top", ".buzz", ".club", ".work", ".click", ".link", ".info", ".biz", ".pw"]

HOMOGLYPH_PATTERNS = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "8": "b",
}


def analyze_url(url_str: str) -> dict:
    """Analyze a URL for phishing indicators."""
    if not url_str.startswith(("http://", "https://")):
        url_str = "https://" + url_str

    try:
        parsed = urlparse(url_str)
    except Exception:
        return {"level": "DANGEROUS", "score": 100, "reasons": ["Invalid URL format"], "domain": url_str}

    domain = parsed.hostname or ""
    path = parsed.path or ""
    scheme = parsed.scheme or ""
    reasons = []
    score = 0  # 0 = safe, 100 = dangerous

    # 1. Check if domain is IP address
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
        reasons.append("🔴 IP address used instead of domain name — a phishing indicator")
        score += 40

    # 2. Check trusted domains
    root_domain = ".".join(domain.split(".")[-2:]) if "." in domain else domain
    if root_domain in TRUSTED_DOMAINS:
        info = TRUSTED_DOMAINS[root_domain]
        return {
            "level": "SAFE",
            "domain": domain,
            "root_domain": root_domain,
            "info": info,
            "scheme": scheme,
            "reasons": [f"✅ This is the official {info['name']} domain ({info['category']})"],
        }

    # 3. Check for suspicious TLDs
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            reasons.append(f"⚠️ Suspicious TLD detected: {tld}")
            score += 25
            break

    # 4. Check for homoglyph attacks (e.g., faceb00k, g00gle)
    for trusted in TRUSTED_DOMAINS:
        base = trusted.split(".")[0]
        normalized = domain.split(".")[0]
        for digit, letter in HOMOGLYPH_PATTERNS.items():
            normalized = normalized.replace(digit, letter)
        if normalized == base and domain.split(".")[0] != base:
            reasons.append(f"🔴 Homoglyph attack: '{domain}' is designed to mimic '{trusted}'")
            score += 45
            break

    # 5. Check HTTP vs HTTPS
    if scheme == "http":
        reasons.append("⚠️ Uses HTTP, not HTTPS — data is not encrypted")
        score += 15

    # 6. Check for too many subdomains
    subdomain_count = len(domain.split(".")) - 2
    if subdomain_count >= 3:
        reasons.append(f"⚠️ Too many subdomains ({subdomain_count}) — this is suspicious")
        score += 20

    # 7. Check for URL shorteners
    shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"]
    if root_domain in shorteners:
        reasons.append("⚠️ URL shortener service — real destination is hidden")
        score += 20

    # 8. Check for suspicious keywords in domain
    suspicious_words = ["login", "verify", "secure", "account", "update", "confirm", "banking", "password"]
    for word in suspicious_words:
        if word in domain.lower():
            reasons.append(f"⚠️ Suspicious keyword in domain: '{word}'")
            score += 15
            break

    # 9. Very long domain
    if len(domain) > 40:
        reasons.append(f"⚠️ Very long domain name ({len(domain)} chars)")
        score += 10

    # Determine level
    if score >= 40:
        level = "DANGEROUS"
    elif score >= 15:
        level = "SUSPICIOUS"
    else:
        level = "UNKNOWN"
        reasons.append("ℹ️ This domain is not recognized — proceed with caution")

    return {
        "level": level,
        "domain": domain,
        "root_domain": root_domain,
        "scheme": scheme,
        "reasons": reasons,
    }


@app.route("/phishing/check-link", methods=["POST"])
def phishing_check_link():
    """Analyze a URL for phishing indicators."""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "No URL provided!"}), 400
    result = analyze_url(url)
    return jsonify(result)


# ─────────────────────────────────────────────────────────────────
# Run
# ─────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "=" * 65)
    print("  🛡️  CYBERLAB — Unified Cybersecurity Education Dashboard")
    print("  Open http://127.0.0.1:5000 in your browser.")
    print("=" * 65 + "\n")
    app.run(debug=True, host="127.0.0.1", port=5000)
