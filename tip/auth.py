"""Users, roles (viewer / analyst / admin), sessions, API tokens, optional proxy SSO."""
import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass
from datetime import timedelta

import jwt

from .util import iso, now

# The plan names both Viewer/Analyst/Admin and Analyst/Senior/Admin, so all four exist.
ROLES = {"viewer": 1, "analyst": 2, "senior": 3, "admin": 4}
COOKIE = "tip_session"
SESSION_HOURS = 12
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,64}$")


@dataclass
class Principal:
    name: str
    role: str
    kind: str          # session | token | sso
    user_id: int = 0

    def allows(self, role):
        return ROLES[self.role] >= ROLES[role]


def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        _, salt, digest = stored.split("$")
        probe = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(probe.hex(), digest)
    except (ValueError, AttributeError):
        return False


def check_password_policy(password):
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    if password.lower() in ("password1234", "changeme1234", "administrator"):
        raise ValueError("password is too common")


def create_user(ctx, username, password, role):
    if role not in ROLES:
        raise ValueError("unknown role")
    if not USERNAME_RE.match(username):
        raise ValueError("username must be 3-64 characters: letters, digits, . _ @ -")
    check_password_policy(password)
    return ctx.db.insert(
        "INSERT INTO users(username, password_hash, role, created) VALUES(?,?,?,?)",
        (username, hash_password(password), role, iso()))


def ensure_admin(ctx):
    """First start: create an admin and write its one-time password to the data directory."""
    if ctx.db.scalar("SELECT COUNT(*) FROM users"):
        return None
    password = os.getenv("TIP_ADMIN_PASSWORD") or secrets.token_urlsafe(18)
    create_user(ctx, os.getenv("TIP_ADMIN_USER", "admin"), password, "admin")
    if not os.getenv("TIP_ADMIN_PASSWORD"):
        path = ctx.config.data_dir / "initial_admin_password.txt"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(f"username: {os.getenv('TIP_ADMIN_USER', 'admin')}\npassword: {password}\n")
        return path
    return None


def login(ctx, username, password, ip):
    """Return (token, user) or raise ValueError. Throttles guessing per user and per address."""
    key_u, key_i = f"login:u:{username.lower()}", f"login:i:{ip}"
    if ctx.cache.incr(key_u, 900) > 8 or ctx.cache.incr(key_i, 900) > 40:
        raise PermissionError("too many attempts, try again in a few minutes")
    user = ctx.db.one("SELECT * FROM users WHERE username=?", (username,))
    # constant-ish work whether or not the user exists
    stored = user["password_hash"] if user and user["password_hash"] else hash_password("x" * 12)
    valid = verify_password(password, stored)
    if not (user and user["active"] and valid):
        ctx.audit(username[:64], "login_failed", ip=ip)
        raise ValueError("invalid username or password")
    ctx.cache.delete(key_u)
    ctx.audit(user["username"], "login", ip=ip)
    return issue_session(ctx, user), user


def issue_session(ctx, user):
    payload = {"sub": user["username"], "uid": user["id"], "tv": user["token_version"],
               "exp": now() + timedelta(hours=SESSION_HOURS)}
    return jwt.encode(payload, ctx.config.secret_key, algorithm="HS256")


def new_api_token(ctx, name, role, created_by):
    token = "tip_" + secrets.token_urlsafe(32)
    ctx.db.execute(
        "INSERT INTO api_tokens(name, token_hash, role, created, created_by) VALUES(?,?,?,?,?)",
        (name, hashlib.sha256(token.encode()).hexdigest(), role, iso(), created_by))
    return token


def authenticate(ctx, request):
    header = request.headers.get("authorization", "")
    raw = None
    if header.lower().startswith("bearer "):
        raw = header[7:].strip()
    elif request.url.path.startswith("/feeds/") and request.query_params.get("token"):
        raw = request.query_params["token"]     # firewall/EDL clients cannot send headers
    if raw is not None:
        row = ctx.db.one("SELECT * FROM api_tokens WHERE token_hash=?", (hashlib.sha256(raw.encode()).hexdigest(),))
        if row:
            if (row["last_used"] or "") < iso(now() - timedelta(minutes=10)):
                ctx.db.execute("UPDATE api_tokens SET last_used=? WHERE id=?", (iso(), row["id"]))
            return Principal(f"token:{row['name']}", row["role"], "token")
        return None
    sso = sso_principal(ctx, request)
    if sso:
        return sso
    cookie = request.cookies.get(COOKIE)
    if cookie:
        try:
            claims = jwt.decode(cookie, ctx.config.secret_key, algorithms=["HS256"])
        except jwt.PyJWTError:
            return None
        user = ctx.db.one("SELECT * FROM users WHERE id=?", (claims.get("uid"),))
        if user and user["active"] and user["token_version"] == claims.get("tv"):
            return Principal(user["username"], user["role"], "session", user["id"])
    return None


def sso_principal(ctx, request):
    """Optional SSO: trust an identity header set by a reverse proxy (Keycloak/oauth2-proxy/Auth.js).

    Only honoured when TIP_SSO_HEADER is set AND the TCP peer is in TIP_SSO_TRUSTED_PROXIES.
    """
    header = os.getenv("TIP_SSO_HEADER")
    if not header:
        return None
    trusted = {p.strip() for p in os.getenv("TIP_SSO_TRUSTED_PROXIES", "").split(",") if p.strip()}
    peer = request.client.host if request.client else ""
    username = request.headers.get(header, "").strip()
    if not trusted or peer not in trusted or not USERNAME_RE.match(username):
        return None
    user = ctx.db.one("SELECT * FROM users WHERE username=?", (username,))
    if user is None:
        role = os.getenv("TIP_SSO_DEFAULT_ROLE", "viewer")
        groups = request.headers.get(os.getenv("TIP_SSO_GROUPS_HEADER", "X-Forwarded-Groups"), "")
        admin_group = os.getenv("TIP_SSO_ADMIN_GROUP")
        if admin_group and admin_group in [g.strip() for g in groups.split(",")]:
            role = "admin"
        ctx.db.insert("INSERT INTO users(username, role, created, sso_subject) VALUES(?,?,?,?)",
                      (username, role if role in ROLES else "viewer", iso(), username))
        user = ctx.db.one("SELECT * FROM users WHERE username=?", (username,))
    if not user["active"]:
        return None
    return Principal(user["username"], user["role"], "sso", user["id"])
