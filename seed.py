"""Demo data. Thresholds are DEMO placeholders, NOT agronomic advice: the agronomy reviewer must supply real, approved values (PRD FR-RISK-07)."""
import json
from weather import db as D
from weather.app import create_app, hash_pw
from datetime import datetime, timezone

app = create_app(); db = app.db; now = D.iso(datetime.now(timezone.utc))
for phone, name, role, pw in [("9000000001", "Demo Farmer", "farmer", "farmer1234"), ("9000000002", "Ops Admin", "ops_admin", "opsadmin123"),
                              ("9000000003", "Agronomy Reviewer", "agronomy_reviewer", "review1234"), ("9000000004", "Auditor", "auditor", "auditor1234"),
                              ("9000000005", "Super Admin", "super_admin", "superadmin1")]:
    D.run(db, "INSERT OR IGNORE INTO users VALUES(?,?,?,?,?,?,?,NULL,?)", (D.uid("usr"), phone, name, role, hash_pw(pw), "en", "active", now))
fid = D.uid("usr"); farmer = D.one(db, "SELECT id FROM users WHERE phone='9000000001'")["id"]
if not D.one(db, "SELECT id FROM farms WHERE owner_id=?", (farmer,)):
    f = D.uid("farm"); D.run(db, "INSERT INTO farms VALUES(?,?,?,?,?,?,?,?)", (f, farmer, "North Plot", 12.9716, 77.5946, 250, "map_pin", now))
    D.run(db, "INSERT INTO crop_profiles VALUES(?,?,?,?,?,?,?)", (D.uid("crp"), f, "tomato", None, "flowering", None, now))
    D.run(db, "INSERT OR REPLACE INTO consents VALUES(?,?,?,?,?)", (farmer, "sms", 1, 0, now))
DEMO = [("frost_demo", "frost", {"metric": "temp_c", "op": "lte", "threshold": 2, "min_hours": 3, "bands": [{"band": "high", "threshold": 0}], "max_age_minutes": 360}),
        ("heat_demo", "heat", {"metric": "temp_c", "op": "gte", "threshold": 40, "min_hours": 3, "bands": [{"band": "high", "threshold": 44}], "max_age_minutes": 360}),
        ("rain_demo", "rain", {"metric": "precip_mm", "op": "gte", "threshold": 10, "min_hours": 3, "bands": [{"band": "high", "threshold": 40}], "max_age_minutes": 360}),
        ("spray_demo", "spray", {"kind": "spray", "marginal_wind_kph": 10, "poor_wind_kph": 20, "poor_precip_mm": 0.2, "max_age_minutes": 360})]
rev = D.one(db, "SELECT id FROM users WHERE phone='9000000003'")["id"]
for rid, hz, d in DEMO:
    D.run(db, "INSERT OR IGNORE INTO rules VALUES(?,?,1,?,NULL,NULL,'active',?,?,?)", (D.uid("rul"), rid, hz, json.dumps(d), rev, rev))
print("Seeded. Logins: 9000000001/farmer1234 (farmer), 9000000002/opsadmin123 (ops), 9000000003/review1234 (reviewer), 9000000004/auditor1234, 9000000005/superadmin1")
