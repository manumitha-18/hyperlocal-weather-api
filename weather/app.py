
"""REST API /api/v1 (modular monolith).
Admin routes are role-gated server-side; /admin serves the separate admin portal.
"""

import os
import json
import re
import hashlib
import secrets
import time
import urllib.request
import urllib.error

from datetime import datetime, timezone, timedelta
from functools import wraps

import jwt
from flask import Flask, request, jsonify, g, send_from_directory
from flask_cors import CORS

from . import db as D, engine as E


ADMIN = {"super_admin", "ops_admin", "agronomy_reviewer", "auditor"}

DISCLAIMER = (
    "Forecasts are uncertain. Decision support only - "
    "follow official warnings and local agronomist advice."
)


def hash_pw(password, salt=None):
    salt = salt or secrets.token_hex(8)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        100_000
    ).hex()
    return salt + "$" + hashed


def check_pw(password, stored_hash):
    try:
        return secrets.compare_digest(
            hash_pw(password, stored_hash.split("$")[0]),
            stored_hash
        )
    except Exception:
        return False


def create_app(cfg=None):
    app = Flask(__name__)

    # ---------- CORS ----------
    CORS(
        app,
        resources={
            r"/api/*": {
                "origins": [
                    "https://hyperlocal-weather-api.vercel.app"
                ],
                "methods": ["GET", "POST", "PUT", "OPTIONS"],
                "allow_headers": [
                    "Content-Type",
                    "Authorization"
                ]
            }
        }
    )

    # ---------- configuration ----------
    app.config.update(
        DB=os.environ.get("WX_DB", "weather.db"),
        SECRET=os.environ.get(
            "WX_SECRET",
            "dev-secret-change-me-0123456789abcdef"
        ),
        DEV_MODE=os.environ.get("WX_DEV", "1") == "1",
        NOW=lambda: datetime.now(timezone.utc),
        PROVIDER=E.MockProvider(
            os.environ.get("WX_SCENARIO", "calm")
        ),
        SMS=E.MockSMS()
    )

    app.config.update(cfg or {})

    # ---------- database ----------
    db = app.db = D.connect(app.config["DB"])

    fails = {}

    def now():
        return app.config["NOW"]()

    # ---------- common helpers ----------
    def err(code, msg, status, **kw):
        return jsonify({
            "error": {
                "code": code,
                "message": msg,
                "correlation_id": D.uid("cor"),
                **kw
            }
        }), status

    def audit(action, target=None, detail=None, reason=None, actor=None):
        D.run(
            db,
            """
            INSERT INTO audit(actor,action,target,detail,reason,ts)
            VALUES(?,?,?,?,?,?)
            """,
            (
                actor or (
                    g.user["sub"] if "user" in g else "anonymous"
                ),
                action,
                target,
                json.dumps(detail) if detail else None,
                reason,
                D.iso(now())
            )
        )

    def email_is_valid(email):
        if not isinstance(email, str):
            return False

        email = email.strip()

        if len(email) > 254:
            return False

        return bool(
            re.fullmatch(
                r"[^@\s]+@[^@\s]+\.[^@\s]+",
                email
            )
        )

    def otp_hash(code):
        return hashlib.sha256(
            str(code).encode()
        ).hexdigest()

    # ---------- email OTP sender ----------
    def send_otp_email(to_email, code, name=""):
        api_key = os.environ.get(
            "RESEND_API_KEY", ""
        ).strip()

        sender = os.environ.get(
            "RESEND_FROM_EMAIL", ""
        ).strip()

        if not api_key or not sender:
            app.logger.error(
                "Resend environment variables are missing"
            )
            return False

        payload = {
            "from": sender,
            "to": [to_email],
            "subject": "KhetiWeather Email Verification",
            "text": (
                f"Hello {name or 'User'},\n\n"
                f"Your KhetiWeather verification code is: {code}\n\n"
                "This code expires in 10 minutes.\n"
                "If you did not request this, please ignore this email."
            )
        }

        request_data = urllib.request.Request(
            "https://api.resend.com/emails",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json"
            },
            method="POST"
        )

        try:
            with urllib.request.urlopen(
                request_data,
                timeout=20
            ) as response:
                return 200 <= response.status < 300

        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode(
                "utf-8",
                errors="replace"
            )
            app.logger.error(
                "Resend HTTP error %s: %s",
                exc.code,
                error_body
            )
            return False

        except Exception:
            app.logger.exception(
                "Resend email delivery failed"
            )
            return False

    # ---------- authentication ----------
    def auth(*roles):
        def deco(f):
            @wraps(f)
            def w(*a, **k):
                header = request.headers.get(
                    "Authorization", ""
                )

                if not header.startswith("Bearer "):
                    return err(
                        "unauthenticated",
                        "Missing, expired or invalid token",
                        401
                    )

                token = header[7:]

                try:
                    token_data = jwt.decode(
                        token,
                        app.config["SECRET"],
                        algorithms=["HS256"],
                        options={"verify_exp": False}
                    )

                    if (
                        "exp" not in token_data
                        or datetime.fromtimestamp(
                            float(token_data["exp"]),
                            timezone.utc
                        ) <= now()
                    ):
                        return err(
                            "unauthenticated",
                            "Missing, expired or invalid token",
                            401
                        )

                except Exception:
                    return err(
                        "unauthenticated",
                        "Missing, expired or invalid token",
                        401
                    )

                user = D.one(
                    db,
                    "SELECT status,role FROM users WHERE id=?",
                    (token_data["sub"],)
                )

                if not user or user["status"] != "active":
                    return err(
                        "unauthenticated",
                        "Account inactive",
                        401
                    )

                g.user = {
                    "sub": token_data["sub"],
                    "role": user["role"]
                }

                if roles and user["role"] not in roles:
                    audit(
                        "security.forbidden",
                        request.path
                    )
                    return err(
                        "forbidden",
                        "Role not permitted",
                        403
                    )

                return f(*a, **k)

            return w
        return deco

    def my_farm(fid):
        farm = D.one(
            db,
            """
            SELECT * FROM farms
            WHERE id=? AND owner_id=?
            """,
            (fid, g.user["sub"])
        )

        if not farm:
            audit(
                "security.cross_farm_attempt",
                fid
            )

        return farm

    # =========================================================
    # AUTHENTICATION: EMAIL REGISTRATION, OTP VERIFICATION, LOGIN
    # =========================================================

    @app.post("/api/v1/auth/register")
    def register():
        b = request.get_json(silent=True) or {}

        email = str(b.get("email", "")).strip().lower()
        password = b.get("password", "")
        name = str(b.get("name", "")).strip()
        phone = str(b.get("phone", "")).strip() or None

        if not email_is_valid(email):
            return err(
                "invalid_request",
                "A valid email address is required",
                400
            )

        if not isinstance(password, str) or len(password) < 8:
            return err(
                "invalid_request",
                "Password must contain at least 8 characters",
                400
            )

        if len(name) > 100:
            return err(
                "invalid_request",
                "Name is too long",
                400
            )

        # Generate a six-digit verification code.
        code = f"{secrets.randbelow(1_000_000):06d}"

        expires_at = D.iso(
            now() + timedelta(minutes=10)
        )

        user_id = D.uid("usr")

        try:
            D.run(
                db,
                """
                INSERT INTO users
                (
                    id,
                    phone,
                    email,
                    name,
                    role,
                    pw,
                    language,
                    status,
                    otp,
                    created_at,
                    otp_expires_at
                )
                VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    user_id,
                    phone,
                    email,
                    name,
                    "farmer",
                    hash_pw(password),
                    b.get("language", "en"),
                    "pending",
                    otp_hash(code),
                    D.iso(now()),
                    expires_at
                )
            )

        except Exception:
            return err(
                "conflict",
                "An account with this email or phone may already exist",
                409
            )

        # Tests can inject a mock sender.
        # Production uses the real Resend email sender.
        sender = app.config.get(
            "OTP_EMAIL_SENDER",
            send_otp_email
        )

        sent = sender(email, code, name)

        if not sent:
            # Remove the pending account if email delivery failed.
            D.run(
                db,
                "DELETE FROM users WHERE id=? AND status='pending'",
                (user_id,)
            )

            return err(
                "email_delivery_failed",
                "Could not send verification email. Please try again later.",
                503
            )

        return jsonify({
            "status": "verification_required",
            "message": "Verification code sent to your email address."
        }), 201

    @app.post("/api/v1/auth/verify")
    def verify():
        b = request.get_json(silent=True) or {}

        email = str(
            b.get("email", "")
        ).strip().lower()

        code = str(
            b.get("code", "")
        ).strip()

        if not email_is_valid(email) or not re.fullmatch(
            r"\d{6}",
            code
        ):
            return err(
                "invalid_request",
                "Valid email and six-digit verification code are required",
                400
            )

        user = D.one(
            db,
            "SELECT * FROM users WHERE email=? COLLATE NOCASE",
            (email,)
        )

        if not user:
            return err(
                "invalid_code",
                "Invalid email or verification code",
                400
            )

        if user["status"] == "active":
            return jsonify({
                "status": "active",
                "message": "Email is already verified."
            })

        if user["status"] != "pending":
            return err(
                "invalid_code",
                "This account cannot be verified",
                400
            )

        if not user["otp"] or not secrets.compare_digest(
            user["otp"],
            otp_hash(code)
        ):
            return err(
                "invalid_code",
                "Invalid verification code",
                400
            )

        expiry = user["otp_expires_at"]

        try:
            expiry_time = datetime.fromisoformat(
                expiry.replace("Z", "+00:00")
            )

            if expiry_time.tzinfo is None:
                expiry_time = expiry_time.replace(
                    tzinfo=timezone.utc
                )

        except Exception:
            return err(
                "invalid_code",
                "Verification code has expired. Please register again.",
                400
            )

        if expiry_time <= now():
            return err(
                "expired_code",
                "Verification code has expired. Please register again.",
                400
            )

        D.run(
            db,
            """
            UPDATE users
            SET status='active',
                otp=NULL,
                otp_expires_at=NULL
            WHERE id=?
            """,
            (user["id"],)
        )

        audit(
            "user.email_verified",
            user["id"]
        )

        return jsonify({
            "status": "active",
            "message": "Email verified successfully."
        })

    @app.post("/api/v1/auth/login")
    def login():
        b = request.get_json(silent=True) or {}

        identifier = str(
            b.get("email") or b.get("phone") or ""
        ).strip()

        password = b.get("password", "")

        if not identifier or not isinstance(password, str):
            return err(
                "invalid_request",
                "Email or phone and password are required",
                400
            )

        tries = [
            t for t in fails.get(identifier, [])
            if t > time.time() - 900
        ]

        if len(tries) >= 5:
            return err(
                "rate_limited",
                "Too many attempts. Please try again later.",
                429
            )

        if "@" in identifier:
            user = D.one(
                db,
                "SELECT * FROM users WHERE email=? COLLATE NOCASE",
                (identifier.lower(),)
            )
        else:
            user = D.one(
                db,
                "SELECT * FROM users WHERE phone=?",
                (identifier,)
            )

        if (
            not user
            or user["status"] != "active"
            or not check_pw(password, user["pw"])
        ):
            fails[identifier] = tries + [time.time()]

            return err(
                "unauthenticated",
                "Invalid credentials or email not verified",
                401
            )

        fails.pop(identifier, None)

        token = jwt.encode(
            {
                "sub": user["id"],
                "role": user["role"],
                "exp": now() + timedelta(
                    hours=1 if user["role"] in ADMIN else 12
                )
            },
            app.config["SECRET"],
            algorithm="HS256"
        )

        return jsonify({
            "access_token": token,
            "role": user["role"]
        })

    # ---------- current user ----------
    @app.get("/api/v1/me")
    @auth()
    def me():
        user = D.one(
            db,
            """
            SELECT id,name,phone,email,role,language,status
            FROM users
            WHERE id=?
            """,
            (g.user["sub"],)
        )

        return jsonify({
            **user,
            "consents": D.rows(
                db,
                """
                SELECT channel,granted,quiet_override,ts
                FROM consents
                WHERE user_id=?
                """,
                (user["id"],)
            )
        })

    @app.put("/api/v1/me/consents")
    @auth("farmer")
    def consent():
        b = request.get_json(silent=True) or {}

        if b.get("channel") not in (
            "sms",
            "whatsapp",
            "inapp"
        ):
            return err(
                "invalid_request",
                "Unknown channel",
                400
            )

        D.run(
            db,
            """
            INSERT OR REPLACE INTO consents
            VALUES(?,?,?,?,?)
            """,
            (
                g.user["sub"],
                b["channel"],
                int(bool(b.get("granted"))),
                int(bool(b.get("quiet_override"))),
                D.iso(now())
            )
        )

        audit(
            "consent.changed",
            b["channel"],
            {"granted": bool(b.get("granted"))}
        )

        return jsonify({"ok": True})

    # =========================================================
    # FARMS
    # =========================================================

    @app.post("/api/v1/farms")
    @auth("farmer")
    def create_farm():
        b = request.get_json(silent=True) or {}

        try:
            lat = float(b["lat"])
            lon = float(b["lon"])

            assert (
                -90 <= lat <= 90
                and -180 <= lon <= 180
                and b.get("name")
            )

        except Exception:
            return err(
                "invalid_request",
                "Name and valid lat/lon required",
                400
            )

        fid = D.uid("farm")

        D.run(
            db,
            """
            INSERT INTO farms
            VALUES(?,?,?,?,?,?,?,?)
            """,
            (
                fid,
                g.user["sub"],
                b["name"],
                lat,
                lon,
                b.get("precision_m", 250),
                b.get("captured_via", "map_pin"),
                D.iso(now())
            )
        )

        audit(
            "farm.created",
            fid,
            {"lat": lat, "lon": lon}
        )

        return jsonify({"id": fid}), 201

    @app.get("/api/v1/farms")
    @auth("farmer")
    def list_farms():
        return jsonify(
            D.rows(
                db,
                "SELECT * FROM farms WHERE owner_id=?",
                (g.user["sub"],)
            )
        )

    @app.get("/api/v1/farms/<fid>")
    @auth("farmer")
    def get_farm(fid):
        farm = my_farm(fid)

        return (
            jsonify(farm)
            if farm
            else err("not_found", "Farm not found", 404)
        )

    @app.post("/api/v1/farms/<fid>/crop-profiles")
    @auth("farmer")
    def crop(fid):
        if not my_farm(fid):
            return err(
                "not_found",
                "Farm not found",
                404
            )

        b = request.get_json(silent=True) or {}

        if not b.get("crop"):
            return err(
                "invalid_request",
                "Crop required",
                422
            )

        cid = D.uid("crp")

        D.run(
            db,
            """
            INSERT INTO crop_profiles
            VALUES(?,?,?,?,?,?,?)
            """,
            (
                cid,
                fid,
                b["crop"],
                b.get("variety"),
                b.get("stage"),
                b.get("sowing_date"),
                D.iso(now())
            )
        )

        audit(
            "crop_profile.created",
            fid,
            b
        )

        return jsonify({"id": cid}), 201

    @app.get("/api/v1/farms/<fid>/forecast")
    @auth("farmer")
    def forecast(fid):
        farm = my_farm(fid)

        if not farm:
            return err(
                "not_found",
                "Farm not found",
                404
            )

        fc = E.get_forecast(db, farm)

        if not fc:
            return jsonify({
                "farm_id": fid,
                "freshness": {
                    "status": "unavailable",
                    "age_minutes": None
                },
                "periods": [],
                "disclaimer": DISCLAIMER
            })

        return jsonify({
            "farm_id": fid,
            "location": {
                "lat": farm["lat"],
                "lon": farm["lon"],
                "precision_m": farm["precision_m"]
            },
            "source": {
                "provider": fc["provider"],
                "source_type": "forecast"
            },
            "issued_at": fc["issued_at"],
            "retrieved_at": fc["retrieved_at"],
            "timezone": "Asia/Kolkata",
            "units": {
                "temperature": "C",
                "precipitation": "mm",
                "wind": "km/h"
            },
            "freshness": E.freshness(
                fc["retrieved_at"],
                now()
            ),
            "periods": fc["periods"],
            "disclaimer": DISCLAIMER
        })

    @app.get("/api/v1/farms/<fid>/risks")
    @auth("farmer")
    def risks(fid):
        farm = my_farm(fid)

        if not farm:
            return err(
                "not_found",
                "Farm not found",
                404
            )

        output = [
            {
                k: alert[k]
                for k in (
                    "hazard",
                    "status",
                    "severity",
                    "valid_from",
                    "valid_to",
                    "reasons",
                    "source",
                    "source_type",
                    "rule_id",
                    "rule_version"
                )
            } | {
                "limitations": alert.get(
                    "limitations",
                    [
                        "Forecast uncertainty increases with lead time."
                    ]
                )
            }
            for alert in E.assess_farm(
                db,
                farm,
                now()
            )
        ]

        return jsonify({
            "farm_id": fid,
            "risks": output,
            "disclaimer": DISCLAIMER
        })

    # =========================================================
    # ALERTS
    # =========================================================

    @app.get("/api/v1/farms/<fid>/alerts")
    @auth("farmer")
    def alerts(fid):
        if not my_farm(fid):
            return err(
                "not_found",
                "Farm not found",
                404
            )

        return jsonify(
            D.rows(
                db,
                """
                SELECT * FROM alerts
                WHERE farm_id=?
                ORDER BY created_at DESC
                """,
                (fid,)
            )
        )

    def alert_action(aid, action):
        alert = D.one(
            db,
            """
            SELECT a.*
            FROM alerts a
            JOIN farms f ON f.id=a.farm_id
            WHERE a.id=? AND f.owner_id=?
            """,
            (aid, g.user["sub"])
        )

        if not alert:
            return err(
                "not_found",
                "Alert not found",
                404
            )

        D.run(
            db,
            "INSERT INTO acks VALUES(?,?,?,?)",
            (
                aid,
                g.user["sub"],
                action,
                D.iso(now())
            )
        )

        return jsonify({
            "ok": True,
            "action": action
        })

    @app.post("/api/v1/alerts/<aid>/acknowledge")
    @auth("farmer")
    def ack(aid):
        return alert_action(
            aid,
            "acknowledged"
        )

    @app.post("/api/v1/alerts/<aid>/help-request")
    @auth("farmer")
    def help_req(aid):
        return alert_action(
            aid,
            "help_requested"
        )

    # =========================================================
    # ADMIN
    # =========================================================

    @app.get("/api/v1/admin/health/providers")
    @auth("super_admin", "ops_admin", "auditor")
    def prov():
        rows = D.rows(
            db,
            "SELECT * FROM providers"
        )

        for row in rows:
            row["freshness"] = E.freshness(
                row["last_success"],
                now()
            )

        return jsonify(rows)

    @app.get("/api/v1/admin/notifications")
    @auth("super_admin", "ops_admin", "auditor")
    def notifs():
        status = request.args.get("status")

        return jsonify(
            D.rows(
                db,
                """
                SELECT id,alert_id,channel,status,retries,detail,created_at
                FROM notifications
                """
                + (" WHERE status=?" if status else "")
                + " ORDER BY created_at DESC LIMIT 200",
                (status,) if status else ()
            )
        )

    @app.post("/api/v1/admin/notifications/<nid>/retry")
    @auth("super_admin", "ops_admin")
    def retry(nid):
        notification = D.one(
            db,
            "SELECT * FROM notifications WHERE id=?",
            (nid,)
        )

        if (
            not notification
            or notification["status"] != "failed"
        ):
            return err(
                "conflict",
                "Only eligible failed notifications can be retried",
                409
            )

        D.run(
            db,
            """
            UPDATE notifications
            SET status='retry_wait',retries=0
            WHERE id=?
            """,
            (nid,)
        )

        audit(
            "notification.retry",
            nid
        )

        return jsonify({"ok": True})

    @app.get("/api/v1/admin/alerts")
    @auth("super_admin", "ops_admin", "auditor")
    def admin_alerts():
        return jsonify(
            D.rows(
                db,
                """
                SELECT * FROM alerts
                ORDER BY created_at DESC
                LIMIT 200
                """
            )
        )

    @app.get("/api/v1/admin/rules")
    @auth(*ADMIN)
    def rules():
        return jsonify(
            D.rows(
                db,
                """
                SELECT * FROM rules
                ORDER BY rule_id,version
                """
            )
        )

    @app.post("/api/v1/admin/rules")
    @auth(
        "super_admin",
        "ops_admin",
        "agronomy_reviewer"
    )
    def new_rule():
        b = request.get_json(silent=True) or {}

        if not (
            b.get("rule_id")
            and b.get("hazard")
            and isinstance(b.get("definition"), dict)
        ):
            return err(
                "invalid_request",
                "rule_id, hazard, definition required",
                400
            )

        version = (
            D.one(
                db,
                """
                SELECT MAX(version) m
                FROM rules
                WHERE rule_id=?
                """,
                (b["rule_id"],)
            )["m"] or 0
        ) + 1

        rid = D.uid("rul")

        D.run(
            db,
            """
            INSERT INTO rules
            VALUES(?,?,?,?,?,?,?,?,?,NULL)
            """,
            (
                rid,
                b["rule_id"],
                version,
                b["hazard"],
                b.get("crop"),
                b.get("stage"),
                "draft",
                json.dumps(b["definition"]),
                g.user["sub"]
            )
        )

        audit(
            "rule.drafted",
            rid,
            {
                "rule_id": b["rule_id"],
                "version": version
            }
        )

        return jsonify({
            "id": rid,
            "version": version
        }), 201

    @app.post("/api/v1/admin/rules/<rid>/approve")
    @auth("agronomy_reviewer")
    def approve(rid):
        rule = D.one(
            db,
            "SELECT * FROM rules WHERE id=?",
            (rid,)
        )

        reason = (
            request.get_json(silent=True) or {}
        ).get("reason")

        if not rule or rule["status"] != "draft":
            return err(
                "conflict",
                "Only draft rules can be approved",
                409
            )

        if not reason:
            return err(
                "invalid_request",
                "Reason required",
                422
            )

        D.run(
            db,
            """
            UPDATE rules
            SET status='superseded'
            WHERE rule_id=? AND status='active'
            """,
            (rule["rule_id"],)
        )

        D.run(
            db,
            """
            UPDATE rules
            SET status='active',approved_by=?
            WHERE id=?
            """,
            (g.user["sub"], rid)
        )

        audit(
            "rule.approved",
            rid,
            reason=reason
        )

        return jsonify({"ok": True})

    @app.get("/api/v1/admin/audit-events")
    @auth("super_admin", "auditor")
    def audits():
        return jsonify(
            D.rows(
                db,
                """
                SELECT * FROM audit
                ORDER BY id DESC
                LIMIT 300
                """
            )
        )

    @app.post("/api/v1/admin/emergency")
    @auth("super_admin", "ops_admin")
    def emergency():
        b = request.get_json(silent=True) or {}

        if not b.get("reason"):
            return err(
                "invalid_request",
                "Reason required",
                422
            )

        D.run(
            db,
            """
            INSERT OR REPLACE INTO settings
            VALUES('emergency_pause',?)
            """,
            ("1" if b.get("enabled") else "0",)
        )

        audit(
            "emergency.set",
            "emergency_pause",
            {"enabled": bool(b.get("enabled"))},
            b["reason"]
        )

        return jsonify({"ok": True})

    @app.post("/api/v1/admin/run-cycle")
    @auth("super_admin", "ops_admin")
    def cycle():
        paused = (
            D.one(
                db,
                """
                SELECT v FROM settings
                WHERE k='emergency_pause'
                """
            ) or {}
        ).get("v") == "1"

        result = E.run_cycle(
            db,
            app.config["PROVIDER"],
            app.config["SMS"],
            now(),
            paused
        )

        audit(
            "cycle.run",
            None,
            result
        )

        return jsonify(result), 202

    # =========================================================
    # DEVELOPMENT HELPERS
    # =========================================================

    @app.post("/api/v1/dev/refresh")
    @auth()
    def dev_refresh():
        if not app.config["DEV_MODE"]:
            return err(
                "not_found",
                "Not available",
                404
            )

        paused = (
            D.one(
                db,
                """
                SELECT v FROM settings
                WHERE k='emergency_pause'
                """
            ) or {}
        ).get("v") == "1"

        return jsonify(
            E.run_cycle(
                db,
                app.config["PROVIDER"],
                app.config["SMS"],
                now(),
                paused
            )
        )

    @app.post("/api/v1/dev/scenario")
    @auth()
    def dev_scenario():
        scenario = (
            request.get_json(silent=True) or {}
        ).get("scenario")

        if (
            not app.config["DEV_MODE"]
            or scenario not in (
                "calm",
                "frost",
                "heat",
                "rain",
                "hail"
            )
        ):
            return err(
                "invalid_request",
                "Not available",
                400
            )

        app.config["PROVIDER"].scenario = scenario

        return jsonify({
            "scenario": scenario
        })

    # ---------- frontend ----------
    @app.get("/")
    @app.get("/admin")
    def site():
        return send_from_directory(
            os.path.dirname(__file__),
            "site.html"
        )

    return app


if __name__ == "__main__":
    create_app().run(
        debug=False,
        port=int(os.environ.get("PORT", 8000))
    )
