"""Ingestion, freshness, versioned rule engine, alert lifecycle, notifications."""
import json
from datetime import datetime, timedelta, timezone
from . import db as D

IST = timezone(timedelta(hours=5, minutes=30))
FRESH_MIN, AGING_MIN, MAX_RETRIES = 180, 360, 3          # FR-WX-05 / FR-ALT-06 (proposed defaults)
BANNED = ["will definitely", "hail will", "will occur", "is safe", "guaranteed"]   # FR-RISK-10
OPS = {"lte": lambda v, t: v <= t, "gte": lambda v, t: v >= t}   # inclusive comparison
HAZARD_LABEL = {"frost": "Frost risk", "heat": "Heat stress", "rain": "Heavy rain likely", "hail": "Possible hail"}

def cell(lat, lon): return f"{round(lat, 1)}:{round(lon, 1)}"   # provider grid cell (shared requests)

def freshness(retrieved_at, now):
    if not retrieved_at: return {"status": "unavailable", "age_minutes": None}
    age = (now - D.parse(retrieved_at)).total_seconds() / 60
    return {"status": "fresh" if age <= FRESH_MIN else "aging" if age <= AGING_MIN else "stale", "age_minutes": round(age)}

# ---------- provider adapters (replaceable) ----------
class MockProvider:
    """Synthetic data ONLY. scenario: calm|frost|rain|heat|hail. Replace with an IMD/commercial adapter."""
    name = "mock"
    def __init__(self, scenario="calm"): self.scenario = scenario
    def fetch(self, lat, lon, now):
        start = now.replace(minute=0, second=0, microsecond=0)
        periods = []
        for i in range(8):
            t, p = 24.0, 0.0
            if self.scenario == "frost" and 2 <= i <= 4: t = 1.5
            if self.scenario == "heat" and 1 <= i <= 3: t = 41.0
            if self.scenario == "rain" and 1 <= i <= 2: p = 12.0
            periods.append({"valid_from": D.iso(start + timedelta(hours=3 * i)), "valid_to": D.iso(start + timedelta(hours=3 * i + 3)),
                            "temp_c": t, "precip_mm": p, "wind_kph": 8.0, "humidity_pct": 60})
        warnings, cov = [], "not_monitored"
        if self.scenario == "hail":
            cov = "monitored"
            warnings = [{"hazard": "hail", "authority": "MOCK-AUTHORITY", "valid_from": periods[2]["valid_from"], "valid_to": periods[3]["valid_to"]}]
        return {"issued_at": D.iso(now - timedelta(minutes=5)), "periods": periods, "warnings": warnings, "hail_coverage": cov}

class MockSMS:
    def __init__(self): self.sent, self.fail_next = [], []     # fail_next: "transient" | "permanent"
    def send(self, to, text):
        if self.fail_next:
            kind = self.fail_next.pop(0)
            raise (TimeoutError if kind == "transient" else ValueError)("simulated provider failure")
        self.sent.append((to, text))

def ingest(db, provider, now):
    """FR-WX-01/02: one fetch per grid cell; failures mark provider degraded, last valid data is kept (and ages)."""
    cells = {}
    for f in D.rows(db, "SELECT lat,lon FROM farms"): cells.setdefault(cell(f["lat"], f["lon"]), (f["lat"], f["lon"]))
    ok = 0
    for c, (lat, lon) in cells.items():
        try:
            d = provider.fetch(lat, lon, now)
            if not d.get("periods"): raise ValueError("schema: no periods")     # quarantine invalid payload
            D.run(db, "INSERT OR REPLACE INTO forecasts VALUES(?,?,?,?,?,?,?)", (c, provider.name, d["issued_at"], D.iso(now),
                  json.dumps(d["periods"]), json.dumps(d["warnings"]), d["hail_coverage"]))
            ok += 1
        except Exception as e:
            D.run(db, "INSERT OR REPLACE INTO providers VALUES(?,?,COALESCE((SELECT last_success FROM providers WHERE name=?),NULL),?)",
                  (provider.name, "degraded", provider.name, str(e)[:200]))
    if ok: D.run(db, "INSERT OR REPLACE INTO providers VALUES(?,?,?,NULL)", (provider.name, "healthy", D.iso(now)))
    return ok

def get_forecast(db, farm):
    r = D.one(db, "SELECT * FROM forecasts WHERE cell=?", (cell(farm["lat"], farm["lon"]),))
    if r: r["periods"], r["warnings"] = json.loads(r["periods"]), json.loads(r["warnings"])
    return r

# ---------- risk engine: pure function of (rule, forecast, crop, now) ----------
def _res(rule, status, sev=None, reasons=(), vf=None, vt=None, src="platform_rule"):
    return {"hazard": rule["hazard"], "rule_id": rule["rule_id"], "rule_version": rule["version"], "status": status,
            "severity": sev, "reasons": list(reasons), "valid_from": vf, "valid_to": vt, "source_type": src}

def evaluate(rule, fc, crop, now):
    d = rule["definition"] if isinstance(rule["definition"], dict) else json.loads(rule["definition"])
    if fc is None: return _res(rule, "insufficient_data", reasons=[{"code": "NO_FORECAST"}])
    fr = freshness(fc["retrieved_at"], now)
    if fr["age_minutes"] is None or fr["age_minutes"] > d.get("max_age_minutes", AGING_MIN):
        return _res(rule, "insufficient_data", reasons=[{"code": "STALE_FORECAST", "age_minutes": fr["age_minutes"]}])
    if rule.get("crop"):
        if not crop or crop["crop"] != rule["crop"]: return _res(rule, "not_applicable", reasons=[{"code": "CROP_MISMATCH"}])
        if rule.get("stage"):
            if not crop.get("stage"): return _res(rule, "insufficient_data", reasons=[{"code": "CROP_STAGE_UNKNOWN"}])
            if crop["stage"] != rule["stage"]: return _res(rule, "not_applicable", reasons=[{"code": "STAGE_MISMATCH"}])
    P = fc["periods"]
    if d.get("kind") == "spray":                                  # status only; never dosage/chemical advice (FR-RISK-05)
        if any(p.get("wind_kph") is None for p in P[:4]): return _res(rule, "insufficient_data", reasons=[{"code": "MISSING_WIND"}])
        w = max(p["wind_kph"] for p in P[:4]); r = max(p.get("precip_mm") or 0 for p in P[:4])
        sev = "poor" if w >= d["poor_wind_kph"] or r >= d["poor_precip_mm"] else "marginal" if w >= d["marginal_wind_kph"] else "good"
        return _res(rule, "assessed", sev, [{"code": "WIND_RAIN_WINDOW", "max_wind_kph": w, "max_precip_mm": r}], P[0]["valid_from"], P[3]["valid_to"])
    m, op, thr = d["metric"], d["op"], d["threshold"]
    have = [p for p in P if p.get(m) is not None]
    if not have: return _res(rule, "insufficient_data", reasons=[{"code": "MISSING_INPUT", "input": m}])   # never a false low-risk
    q = [p for p in have if OPS[op](p[m], thr)]
    hours = sum((D.parse(p["valid_to"]) - D.parse(p["valid_from"])).total_seconds() for p in q) / 3600   # tz-safe duration
    if not q or hours < d.get("min_hours", 1): return _res(rule, "assessed", "none", [{"code": "BELOW_THRESHOLD"}])
    worst = (min if op == "lte" else max)(p[m] for p in q)
    sev = "moderate"
    for b in d.get("bands", []):
        if OPS[op](worst, b["threshold"]): sev = b["band"]
    reasons = [{"code": "THRESHOLD_MET", "metric": m, "value": worst, "threshold": thr, "hours": hours}]
    if d.get("optional") and any(p.get(d["optional"]) is None for p in q): reasons.append({"code": "OPTIONAL_INPUT_UNAVAILABLE", "input": d["optional"]})
    return _res(rule, "assessed", sev, reasons, q[0]["valid_from"], q[-1]["valid_to"])

def hail(fc):
    """FR-RISK-04/09: hail only from qualifying source coverage; never inferred from rain."""
    cov = fc["hail_coverage"] if fc else "not_monitored"
    base = {"hazard": "hail", "rule_id": None, "rule_version": None, "reasons": [], "coverage": cov}
    if cov not in ("monitored", "partial"):
        return {**base, "status": "not_monitored", "severity": None, "valid_from": None, "valid_to": None, "source_type": None,
                "limitations": ["Hail alerts are not available for this area."]}
    w = [x for x in fc["warnings"] if x["hazard"] == "hail"]
    if not w: return {**base, "status": "assessed", "severity": "none", "valid_from": None, "valid_to": None, "source_type": "official_warning"}
    return {**base, "status": "assessed", "severity": "high", "valid_from": w[0]["valid_from"], "valid_to": w[0]["valid_to"], "source_type": "official_warning",
            "reasons": [{"code": "OFFICIAL_WARNING", "authority": w[0]["authority"]}], "limitations": ["Warning areas are coarse; hail is highly localized."]}

def assess_farm(db, farm, now):
    fc = get_forecast(db, farm)
    crop = D.one(db, "SELECT * FROM crop_profiles WHERE farm_id=? ORDER BY created_at DESC LIMIT 1", (farm["id"],))
    out = [evaluate(r, fc, crop, now) for r in D.rows(db, "SELECT * FROM rules WHERE status='active'")]   # only approved+active rules
    out.append(hail(fc))
    src = {"provider": fc["provider"], "issued_at": fc["issued_at"], "retrieved_at": fc["retrieved_at"]} if fc else None
    for a in out:
        a.update(farm_id=farm["id"], source=src, id=D.uid("ras"))
        D.run(db, "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (a["id"], farm["id"], a["hazard"], a["severity"], a["status"],
              json.dumps(a["reasons"]), a["rule_id"], a["rule_version"], json.dumps(src), a["valid_from"], a["valid_to"], D.iso(now)))
    return out

# ---------- alerts: dedupe, material change, lifecycle ----------
def _event(db, a, now):
    D.run(db, "INSERT INTO alert_events(alert_id,revision,state,severity,valid_from,valid_to,ts) VALUES(?,?,?,?,?,?,?)",
          (a["id"], a["revision"], a["state"], a["severity"], a["valid_from"], a["valid_to"], D.iso(now)))

def upsert_alert(db, a, now, shift_min=60):
    """Returns (alert, is_update) or None when suppressed as duplicate / not alert-worthy."""
    if a["status"] != "assessed" or a["severity"] not in ("moderate", "high", "critical"): return None
    cur = D.one(db, "SELECT * FROM alerts WHERE farm_id=? AND hazard=? AND state IN('scheduled','active') ORDER BY created_at DESC", (a["farm_id"], a["hazard"]))
    if cur:
        sh = max(abs((D.parse(a["valid_from"]) - D.parse(cur["valid_from"])).total_seconds()), abs((D.parse(a["valid_to"]) - D.parse(cur["valid_to"])).total_seconds())) / 60
        if a["severity"] == cur["severity"] and sh <= shift_min: return None        # FR-ALT-02 duplicate
        D.run(db, "UPDATE alerts SET severity=?,valid_from=?,valid_to=?,revision=revision+1,state='active',rule_version=? WHERE id=?",
              (a["severity"], a["valid_from"], a["valid_to"], a["rule_version"], cur["id"]))
        al = D.one(db, "SELECT * FROM alerts WHERE id=?", (cur["id"],)); _event(db, al, now); return al, True
    st = "scheduled" if D.parse(a["valid_from"]) > now else "active"
    al = {"id": D.uid("alt"), "farm_id": a["farm_id"], "hazard": a["hazard"], "severity": a["severity"], "state": st, "revision": 1,
          "valid_from": a["valid_from"], "valid_to": a["valid_to"], "source_type": a["source_type"], "rule_version": a["rule_version"], "created_at": D.iso(now)}
    D.run(db, "INSERT INTO alerts VALUES(:id,:farm_id,:hazard,:severity,:state,:revision,:valid_from,:valid_to,:source_type,:rule_version,:created_at)", al)
    _event(db, al, now); return al, False

def expire_alerts(db, now):
    for al in D.rows(db, "SELECT * FROM alerts WHERE state IN('scheduled','active')"):
        if D.parse(al["valid_to"]) <= now:
            D.run(db, "UPDATE alerts SET state='expired' WHERE id=?", (al["id"],)); al["state"] = "expired"; _event(db, al, now)
            D.run(db, "UPDATE notifications SET status='expired' WHERE alert_id=? AND status IN('queued','retry_wait')", (al["id"],))
        elif al["state"] == "scheduled" and D.parse(al["valid_from"]) <= now:
            D.run(db, "UPDATE alerts SET state='active' WHERE id=?", (al["id"],))

# ---------- messages ----------
def render(al, farm_name, update=False):
    w = f"{D.parse(al['valid_from']).astimezone(IST):%H:%M}-{D.parse(al['valid_to']).astimezone(IST):%H:%M} IST"
    if al["hazard"] == "hail":
        src = "OFFICIAL WARNING" if al["source_type"] == "official_warning" else "Platform assessment"
        t = f"{src}: possible hail near {farm_name}, {w}. Put safety first. Reply 1 = seen, 2 = help."
    else:
        t = f"{HAZARD_LABEL[al['hazard']]} at {farm_name}, {w} (platform forecast estimate). Reply 1 = seen, 2 = help."
    t = ("Update: " + t) if update else t
    for b in BANNED:
        if b in t.lower(): raise ValueError(f"banned phrase in template: {b}")
    return t

def _consent(db, uid_, ch): return D.one(db, "SELECT * FROM consents WHERE user_id=? AND channel=? AND granted=1", (uid_, ch))
def _quiet(now): h = now.astimezone(IST).hour; return h >= 22 or h < 6

def queue_notifications(db, al, farm, now, update):
    text = render(al, farm["name"], update)
    chans = ["inapp"] + (["sms"] if al["severity"] in ("moderate", "high", "critical") else [])
    for ch in chans:
        key = f"{al['id']}:{al['revision']}:{farm['owner_id']}:{ch}"
        status, detail = "queued", None
        if ch == "inapp": status = "delivered"
        else:
            c = _consent(db, farm["owner_id"], "sms")
            if not c: status, detail = "suppressed", "no_consent"
            elif _quiet(now) and not (al["severity"] in ("high", "critical") and c["quiet_override"]): status, detail = "suppressed", "quiet_hours"
        D.run(db, "INSERT OR IGNORE INTO notifications VALUES(?,?,?,?,?,?,?,0,?,?,?)",
              (D.uid("ntf"), al["id"], al["revision"], farm["owner_id"], ch, text, status, key, detail, D.iso(now)))

def dispatch(db, sms, now, paused=False):
    """Re-checks consent + alert validity before every send (idempotent via idem_key; bounded retry)."""
    n = 0
    for nt in D.rows(db, "SELECT n.*,a.severity sev,a.state astate,a.valid_to avt,u.phone FROM notifications n JOIN alerts a ON a.id=n.alert_id JOIN users u ON u.id=n.user_id WHERE n.channel='sms' AND n.status IN('queued','retry_wait')"):
        if paused and nt["sev"] != "critical": continue                 # emergency mode pauses non-critical
        if nt["astate"] in ("cancelled", "expired") or D.parse(nt["avt"]) <= now:
            D.run(db, "UPDATE notifications SET status='expired' WHERE id=?", (nt["id"],)); continue
        if not _consent(db, nt["user_id"], "sms"):
            D.run(db, "UPDATE notifications SET status='suppressed',detail='no_consent' WHERE id=?", (nt["id"],)); continue
        try:
            sms.send(nt["phone"], nt["text"]); D.run(db, "UPDATE notifications SET status='sent' WHERE id=?", (nt["id"],)); n += 1
        except TimeoutError as e:
            r = nt["retries"] + 1
            D.run(db, "UPDATE notifications SET status=?,retries=?,detail=? WHERE id=?", ("failed" if r >= MAX_RETRIES else "retry_wait", r, str(e), nt["id"]))
        except Exception as e:
            D.run(db, "UPDATE notifications SET status='failed',detail=? WHERE id=?", (str(e), nt["id"]))
    return n

def run_cycle(db, provider, sms, now, paused=False):
    ingested = ingest(db, provider, now); expire_alerts(db, now); created = []
    for f in D.rows(db, "SELECT * FROM farms"):
        for a in assess_farm(db, f, now):
            r = upsert_alert(db, a, now)
            if r: queue_notifications(db, r[0], f, now, r[1]); created.append(r[0]["id"])
    return {"ingested_cells": ingested, "alerts_changed": created, "sms_sent": dispatch(db, sms, now, paused)}
