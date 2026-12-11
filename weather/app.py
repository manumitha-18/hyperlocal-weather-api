
"""REST API /api/v1 (modular monolith). Admin routes are role-gated server-side; /admin serves the separate admin portal."""
import os, json, hashlib, secrets, time
from datetime import datetime, timezone, timedelta
from functools import wraps
import jwt
from flask import Flask, request, jsonify, g, send_from_directory
from flask_cors import CORS
from . import db as D, engine as E

ADMIN = {"super_admin", "ops_admin", "agronomy_reviewer", "auditor"}
DISCLAIMER = "Forecasts are uncertain. Decision support only - follow official warnings and local agronomist advice."


def hash_pw(p, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100_000).hex()


def check_pw(p, h):
    return secrets.compare_digest(hash_pw(p, h.split("$")[0]), h)


def create_app(cfg=None):
    app = Flask(__name__)

    # Allow requests from the deployed Vercel frontend
    CORS(
        app,
        resources={
            r"/api/*": {
                "origins": ["https://hyperlocal-weather-api.vercel.app"],
                "methods": ["GET", "POST", "PUT", "OPTIONS"],
                "allow_headers": ["Content-Type", "Authorization"]
            }
        }
    )

    app.config.update(
        DB=os.environ.get("WX_DB", "weather.db"),
        SECRET=os.environ.get("WX_SECRET", "dev-secret-change-me-0123456789abcdef"),
        DEV_MODE=os.environ.get("WX_DEV", "1") == "1",
        NOW=lambda: datetime.now(timezone.utc),
        PROVIDER=E.MockProvider(os.environ.get("WX_SCENARIO", "calm")),
        SMS=E.MockSMS()
    )
    app.config.update(cfg or {})

    db = app.db = D.connect(app.config["DB"])
    fails = {}
    now = lambda: app.config["NOW"]()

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
            "INSERT INTO audit(actor,action,target,detail,reason,ts) VALUES(?,?,?,?,?,?)",
            (
                actor or (g.user["sub"] if "user" in g else "anonymous"),
                action,
                target,
                json.dumps(detail) if detail else None,
                reason,
                D.iso(now())
            )
        )

    # ---------- authentication ----------
    def auth(*roles):
        def deco(f):
            @wraps(f)
            def w(*a, **k):
                try:
                    t = jwt.decode(
                        request.headers.get("Authorization", "")[7:],
                        app.config["SECRET"],
                        algorithms=["HS256"],
                        options={"verify_exp": False}
                    )

                    # Validate expiry using the application's configured clock
                    if (
                        "exp" not in t
                        or datetime.fromtimestamp(float(t["exp"]), timezone.utc) <= now()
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

                u = D.one(
                    db,
                    "SELECT status,role FROM users WHERE id=?",
                    (t["sub"],)
                )

                if not u or u["status"] != "active":
                    return err("unauthenticated", "Account inactive", 401)

                g.user = {"sub": t["sub"], "role": u["role"]}

                if roles and u["role"] not in roles:
                    audit("security.forbidden", request.path)
                    return err("forbidden", "Role not permitted", 403)

                return f(*a, **k)

            return w
        return deco

    def my_farm(fid):
        # Object-level authorization: foreign IDs look like "not found"
        f = D.one(
            db,
            "SELECT * FROM farms WHERE id=? AND owner_id=?",
            (fid, g.user["sub"])
        )
        if not f:
            audit("security.cross_farm_attempt", fid)
        return f

    # ---------- identity ----------
    @app.post("/api/v1/auth/register")
    def register():
        b = request.get_json(silent=True) or {}

        if not (
            b.get("phone")
            and b.get("password")
            and len(b["password"]) >= 8
        ):
            return err(
                "invalid_request",
                "phone and password (8+ chars) required",
                400
            )

        code = f"{secrets.randbelow(10**6):06d}"

        try:
            D.run(
                db,
                "INSERT INTO users VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    D.uid("usr"),
                    b["phone"],
                    b.get("name"),
                    "farmer",
                    hash_pw(b["password"]),
                    b.get("language", "en"),
                    "pending",
                    hashlib.sha256(code.encode()).hexdigest(),
                    D.iso(now())
                )
            )
        except Exception:
            return err("conflict", "Account already exists", 409)

        return jsonify({
            "status": "verification_required",
            **({"dev_otp": code} if app.config["DEV_MODE"] else {})
        }), 201

    @app.post("/api/v1/auth/verify")
    def verify():
        b = request.get_json(silent=True) or {}
        u = D.one(db, "SELECT * FROM users WHERE phone=?", (b.get("phone"),))

        if not u or u["otp"] != hashlib.sha256(
            str(b.get("code")).encode()
        ).hexdigest():
            return err("invalid_code", "Invalid code", 400)

        D.run(
            db,
            "UPDATE users SET status='active',otp=NULL WHERE id=?",
            (u["id"],)
        )
        return jsonify({"status": "active"})

    @app.post("/api/v1/auth/login")
    def login():
        b = request.get_json(silent=True) or {}
        ph = b.get("phone", "")
        tries = [
            t for t in fails.get(ph, [])
            if t > time.time() - 900
        ]

        if len(tries) >= 5:
            return err("rate_limited", "Too many attempts", 429)

        u = D.one(db, "SELECT * FROM users WHERE phone=?", (ph,))

        if (
            not u
            or u["status"] != "active"
            or not check_pw(b.get("password", ""), u["pw"])
        ):
            fails[ph] = tries + [time.time()]
            return err("unauthenticated", "Invalid credentials", 401)

        tok = jwt.encode(
            {
                "sub": u["id"],
                "role": u["role"],
                "exp": now() + timedelta(
                    hours=1 if u["role"] in ADMIN else 12
                )
            },
            app.config["SECRET"],
            algorithm="HS256"
        )

        return jsonify({
            "access_token": tok,
            "role": u["role"]
        })

    @app.get("/api/v1/me")
    @auth()
    def me():
        u = D.one(
            db,
            "SELECT id,name,phone,role,language,status FROM users WHERE id=?",
            (g.user["sub"],)
        )
        return jsonify({
            **u,
            "consents": D.rows(
                db,
                "SELECT channel,granted,quiet_override,ts FROM consents WHERE user_id=?",
                (u["id"],)
            )
        })

    @app.put("/api/v1/me/consents")
    @auth("farmer")
    def consent():
        b = request.get_json(silent=True) or {}

        if b.get("channel") not in ("sms", "whatsapp", "inapp"):
            return err("invalid_request", "unknown channel", 400)

        D.run(
            db,
            "INSERT OR REPLACE INTO consents VALUES(?,?,?,?,?)",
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

    # ---------- farms ----------
    @app.post("/api/v1/farms")
    @auth("farmer")
    def create_farm():
        b = request.get_json(silent=True) or {}

        try:
            lat, lon = float(b["lat"]), float(b["lon"])
            assert -90 <= lat <= 90 and -180 <= lon <= 180 and b.get("name")
        except Exception:
            return err("invalid_request", "name and valid lat/lon required", 400)

        fid = D.uid("farm")

        D.run(
            db,
            "INSERT INTO farms VALUES(?,?,?,?,?,?,?,?)",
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

        audit("farm.created", fid, {"lat": lat, "lon": lon})
        return jsonify({"id": fid}), 201

    @app.get("/api/v1/farms")
    @auth("farmer")
    def list_farms():
        return jsonify(
            D.rows(db, "SELECT * FROM farms WHERE owner_id=?", (g.user["sub"],))
        )

    @app.get("/api/v1/farms/<fid>")
    @auth("farmer")
    def get_farm(fid):
        f = my_farm(fid)
        return jsonify(f) if f else err("not_found", "Farm not found", 404)

    @app.post("/api/v1/farms/<fid>/crop-profiles")
    @auth("farmer")
    def crop(fid):
        if not my_farm(fid):
            return err("not_found", "Farm not found", 404)

        b = request.get_json(silent=True) or {}

        if not b.get("crop"):
            return err("invalid_request", "crop required", 422)

        cid = D.uid("crp")

        D.run(
            db,
            "INSERT INTO crop_profiles VALUES(?,?,?,?,?,?,?)",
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

        audit("crop_profile.created", fid, b)
        return jsonify({"id": cid}), 201

    @app.get("/api/v1/farms/<fid>/forecast")
    @auth("farmer")
    def forecast(fid):
        f = my_farm(fid)

        if not f:
            return err("not_found", "Farm not found", 404)

        fc = E.get_forecast(db, f)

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
                "lat": f["lat"],
                "lon": f["lon"],
                "precision_m": f["precision_m"]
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
            "freshness": E.freshness(fc["retrieved_at"], now()),
            "periods": fc["periods"],
            "disclaimer": DISCLAIMER
        })

    @app.get("/api/v1/farms/<fid>/risks")
    @auth("farmer")
    def risks(fid):
        f = my_farm(fid)

        if not f:
            return err("not_found", "Farm not found", 404)

        out = [
            {
                k: a[k]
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
                "limitations": a.get(
                    "limitations",
                    ["Forecast uncertainty increases with lead time."]
                )
            }
            for a in E.assess_farm(db, f, now())
        ]

        return jsonify({
            "farm_id": fid,
            "risks": out,
            "disclaimer": DISCLAIMER
        })

    # ---------- alerts ----------
    @app.get("/api/v1/farms/<fid>/alerts")
    @auth("farmer")
    def alerts(fid):
        if not my_farm(fid):
            return err("not_found", "Farm not found", 404)

        return jsonify(
            D.rows(
                db,
                "SELECT * FROM alerts WHERE farm_id=? ORDER BY created_at DESC",
                (fid,)
            )
        )

    def alert_action(aid, action):
        a = D.one(
            db,
            "SELECT a.* FROM alerts a JOIN farms f ON f.id=a.farm_id WHERE a.id=? AND f.owner_id=?",
            (aid, g.user["sub"])
        )

        if not a:
            return err("not_found", "Alert not found", 404)

        D.run(
            db,
            "INSERT INTO acks VALUES(?,?,?,?)",
            (aid, g.user["sub"], action, D.iso(now()))
        )

        return jsonify({"ok": True, "action": action})

    @app.post("/api/v1/alerts/<aid>/acknowledge")
    @auth("farmer")
    def ack(aid):
        return alert_action(aid, "acknowledged")

    @app.post("/api/v1/alerts/<aid>/help-request")
    @auth("farmer")
    def help_req(aid):
        return alert_action(aid, "help_requested")

    # ---------- admin ----------
    @app.get("/api/v1/admin/health/providers")
    @auth("super_admin", "ops_admin", "auditor")
    def prov():
        rows = D.rows(db, "SELECT * FROM providers")

        for r in rows:
            r["freshness"] = E.freshness(r["last_success"], now())

        return jsonify(rows)

    @app.get("/api/v1/admin/notifications")
    @auth("super_admin", "ops_admin", "auditor")
    def notifs():
        s = request.args.get("status")

        return jsonify(
            D.rows(
                db,
                "SELECT id,alert_id,channel,status,retries,detail,created_at FROM notifications"
                + (" WHERE status=?" if s else "")
                + " ORDER BY created_at DESC LIMIT 200",
                (s,) if s else ()
            )
        )

    @app.post("/api/v1/admin/notifications/<nid>/retry")
    @auth("super_admin", "ops_admin")
    def retry(nid):
        n = D.one(db, "SELECT * FROM notifications WHERE id=?", (nid,))

        if not n or n["status"] != "failed":
            return err(
                "conflict",
                "Only eligible failed notifications can be retried",
                409
            )

        D.run(
            db,
            "UPDATE notifications SET status='retry_wait',retries=0 WHERE id=?",
            (nid,)
        )

        audit("notification.retry", nid)
        return jsonify({"ok": True})

    @app.get("/api/v1/admin/alerts")
    @auth("super_admin", "ops_admin", "auditor")
    def admin_alerts():
        return jsonify(
            D.rows(db, "SELECT * FROM alerts ORDER BY created_at DESC LIMIT 200")
        )

    @app.get("/api/v1/admin/rules")
    @auth(*ADMIN)
    def rules():
        return jsonify(
            D.rows(db, "SELECT * FROM rules ORDER BY rule_id,version")
        )

    @app.post("/api/v1/admin/rules")
    @auth("super_admin", "ops_admin", "agronomy_reviewer")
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

        v = (
            D.one(
                db,
                "SELECT MAX(version) m FROM rules WHERE rule_id=?",
                (b["rule_id"],)
            )["m"] or 0
        ) + 1

        rid = D.uid("rul")

        D.run(
            db,
            "INSERT INTO rules VALUES(?,?,?,?,?,?,?,?,?,NULL)",
            (
                rid,
                b["rule_id"],
                v,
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
            {"rule_id": b["rule_id"], "version": v}
        )

        return jsonify({"id": rid, "version": v}), 201

    @app.post("/api/v1/admin/rules/<rid>/approve")
    @auth("agronomy_reviewer")
    def approve(rid):
        r = D.one(db, "SELECT * FROM rules WHERE id=?", (rid,))
        reason = (request.get_json(silent=True) or {}).get("reason")

        if not r or r["status"] != "draft":
            return err("conflict", "Only draft rules can be approved", 409)

        if not reason:
            return err("invalid_request", "reason required", 422)

        D.run(
            db,
            "UPDATE rules SET status='superseded' WHERE rule_id=? AND status='active'",
            (r["rule_id"],)
        )

        D.run(
            db,
            "UPDATE rules SET status='active',approved_by=? WHERE id=?",
            (g.user["sub"], rid)
        )

        audit("rule.approved", rid, reason=reason)
        return jsonify({"ok": True})

    @app.get("/api/v1/admin/audit-events")
    @auth("super_admin", "auditor")
    def audits():
        return jsonify(
            D.rows(db, "SELECT * FROM audit ORDER BY id DESC LIMIT 300")
        )

    @app.post("/api/v1/admin/emergency")
    @auth("super_admin", "ops_admin")
    def emergency():
        b = request.get_json(silent=True) or {}

        if not b.get("reason"):
            return err("invalid_request", "reason required", 422)

        D.run(
            db,
            "INSERT OR REPLACE INTO settings VALUES('emergency_pause',?)",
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
        p = (
            D.one(db, "SELECT v FROM settings WHERE k='emergency_pause'") or {}
        ).get("v") == "1"

        r = E.run_cycle(
            db,
            app.config["PROVIDER"],
            app.config["SMS"],
            now(),
            p
        )

        audit("cycle.run", None, r)
        return jsonify(r), 202

    # ---------- demo helpers ----------
    @app.post("/api/v1/dev/refresh")
    @auth()
    def dev_refresh():
        if not app.config["DEV_MODE"]:
            return err("not_found", "Not available", 404)

        p = (
            D.one(db, "SELECT v FROM settings WHERE k='emergency_pause'") or {}
        ).get("v") == "1"

        return jsonify(
            E.run_cycle(
                db,
                app.config["PROVIDER"],
                app.config["SMS"],
                now(),
                p
            )
        )

    @app.post("/api/v1/dev/scenario")
    @auth()
    def dev_scenario():
        s = (request.get_json(silent=True) or {}).get("scenario")

        if not app.config["DEV_MODE"] or s not in (
            "calm", "frost", "heat", "rain", "hail"
        ):
            return err("invalid_request", "Not available", 400)

        app.config["PROVIDER"].scenario = s
        return jsonify({"scenario": s})

    @app.get("/")
    @app.get("/admin")
    def site():
        return send_from_directory(os.path.dirname(__file__), "site.html")

    return app


if __name__ == "__main__":
    create_app().run(
        debug=False,
        port=int(os.environ.get("PORT", 8000))
    )
