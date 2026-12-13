
import json
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone

from weather import db as D, engine as E
from weather.app import create_app, hash_pw


NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


def rule(thr=2, hours=3, stale=360):
    return {
        "rule_id": "frost_t",
        "version": 1,
        "hazard": "frost",
        "crop": None,
        "stage": None,
        "definition": {
            "metric": "temp_c",
            "op": "lte",
            "threshold": thr,
            "min_hours": hours,
            "max_age_minutes": stale
        }
    }


def fc(temps, retrieved=NOW):
    ps = [
        {
            "valid_from": D.iso(NOW + timedelta(hours=i)),
            "valid_to": D.iso(NOW + timedelta(hours=i + 1)),
            "temp_c": t
        }
        for i, t in enumerate(temps)
    ]

    return {
        "retrieved_at": D.iso(retrieved),
        "periods": ps
    }


class RuleBoundaries(unittest.TestCase):

    def test_exact_threshold_triggers(self):
        self.assertEqual(
            E.evaluate(rule(), fc([2.0] * 3), None, NOW)["severity"],
            "moderate"
        )

    def test_just_above_no_alert(self):
        self.assertEqual(
            E.evaluate(rule(), fc([2.1] * 3), None, NOW)["severity"],
            "none"
        )

    def test_duration_one_short(self):
        self.assertEqual(
            E.evaluate(rule(), fc([1.0] * 2 + [9.0]), None, NOW)["severity"],
            "none"
        )

    def test_missing_input_is_unknown_not_low(self):
        self.assertEqual(
            E.evaluate(rule(), fc([None] * 3), None, NOW)["status"],
            "insufficient_data"
        )

    def test_stale_forecast(self):
        self.assertEqual(
            E.evaluate(
                rule(),
                fc([0] * 3, NOW - timedelta(hours=7)),
                None,
                NOW
            )["status"],
            "insufficient_data"
        )

    def test_unknown_stage_not_assumed(self):
        r = rule()
        r["crop"], r["stage"] = "tomato", "flowering"

        self.assertEqual(
            E.evaluate(
                r,
                fc([0] * 3),
                {"crop": "tomato", "stage": None},
                NOW
            )["status"],
            "insufficient_data"
        )

    def test_banned_wording(self):
        al = {
            "hazard": "hail",
            "source_type": "official_warning",
            "valid_from": D.iso(NOW),
            "valid_to": D.iso(NOW + timedelta(hours=2))
        }

        self.assertIn("possible hail", E.render(al, "North Plot"))

        with self.assertRaises(ValueError):
            E.render(al, "hail will occur")


class Api(unittest.TestCase):

    def setUp(self):
        self.sms = E.MockSMS()
        self.prov = E.MockProvider("frost")

        # Store OTPs only inside this test instance.
        self.otp_codes = {}

        def capture_otp(email, code, name=""):
            self.otp_codes[email] = code
            return True

        self.app = create_app({
            "DB": ":memory:",
            "NOW": lambda: NOW,
            "PROVIDER": self.prov,
            "SMS": self.sms,
            "OTP_EMAIL_SENDER": capture_otp
        })

        self.c = self.app.test_client()
        self.db = self.app.db

        D.run(
            self.db,
            """
            INSERT INTO rules
            VALUES('r1','frost_t',1,'frost',NULL,NULL,'active',?,'x','x')
            """,
            (json.dumps(rule()["definition"]),)
        )

        # Existing admin and reviewer test accounts.
        for i, role in enumerate([
            "ops_admin",
            "agronomy_reviewer",
            "auditor"
        ]):
            D.run(
                self.db,
                """
                INSERT INTO users
                (id, phone, name, role, pw, language, status, otp, created_at)
                VALUES(?,?,?,?,?,'en','active',NULL,?)
                """,
                (
                    f"u{i}",
                    f"90{i}",
                    role,
                    role,
                    hash_pw("password123"),
                    D.iso(NOW)
                )
            )

    # Email-based farmer registration and OTP verification.
    def farmer(self, phone="111"):
        email = f"farmer{phone}@example.com"

        response = self.c.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "phone": phone,
                "password": "password123"
            }
        )

        self.assertEqual(
            response.status_code,
            201,
            response.get_json()
        )

        self.assertIn(email, self.otp_codes)

        otp = self.otp_codes[email]

        verify_response = self.c.post(
            "/api/v1/auth/verify",
            json={
                "email": email,
                "code": otp
            }
        )

        self.assertEqual(
            verify_response.status_code,
            200,
            verify_response.get_json()
        )

        return self.login(email)

    # Supports email login for farmers and phone login for existing admins.
    def login(self, identifier):
        credentials = {
            "password": "password123"
        }

        if "@" in identifier:
            credentials["email"] = identifier
        else:
            credentials["phone"] = identifier

        response = self.c.post(
            "/api/v1/auth/login",
            json=credentials
        )

        self.assertEqual(
            response.status_code,
            200,
            response.get_json()
        )

        return {
            "Authorization": (
                "Bearer " + response.get_json()["access_token"]
            )
        }

    def farm(self, h):
        response = self.c.post(
            "/api/v1/farms",
            json={
                "name": "North Plot",
                "lat": 12.97,
                "lon": 77.59
            },
            headers=h
        )

        self.assertEqual(response.status_code, 201, response.get_json())

        fid = response.get_json()["id"]

        self.c.put(
            "/api/v1/me/consents",
            json={
                "channel": "sms",
                "granted": True
            },
            headers=h
        )

        return fid

    def test_unverified_cannot_login(self):
        email = "unverified@example.com"

        response = self.c.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "phone": "5",
                "password": "password123"
            }
        )

        self.assertEqual(response.status_code, 201)

        login_response = self.c.post(
            "/api/v1/auth/login",
            json={
                "email": email,
                "password": "password123"
            }
        )

        self.assertEqual(login_response.status_code, 401)

    def test_cross_farm_access_is_404_and_audited(self):
        a = self.farmer("111")
        b = self.farmer("222")

        fid = self.farm(a)

        self.assertEqual(
            self.c.get(f"/api/v1/farms/{fid}", headers=b).status_code,
            404
        )

        self.assertEqual(
            self.c.get(f"/api/v1/farms/{fid}/risks", headers=b).status_code,
            404
        )

        self.assertTrue(
            D.one(
                self.db,
                "SELECT 1 FROM audit WHERE action='security.cross_farm_attempt'"
            )
        )

    def test_role_separation(self):
        f = self.farmer()

        self.assertEqual(
            self.c.get(
                "/api/v1/admin/audit-events",
                headers=f
            ).status_code,
            403
        )

        ops = self.login("900")

        self.assertEqual(
            self.c.post(
                "/api/v1/admin/rules/r1/approve",
                headers=ops,
                json={"reason": "x"}
            ).status_code,
            403
        )

    def test_rule_lifecycle_and_versioning(self):
        rv = self.login("901")

        d = {
            "rule_id": "frost_t",
            "hazard": "frost",
            "definition": rule()["definition"]
        }

        r = self.c.post(
            "/api/v1/admin/rules",
            json=d,
            headers=rv
        ).get_json()

        self.assertEqual(r["version"], 2)

        self.assertEqual(
            self.c.post(
                f"/api/v1/admin/rules/{r['id']}/approve",
                json={"reason": "reviewed"},
                headers=rv
            ).status_code,
            200
        )

        self.assertEqual(
            D.one(
                self.db,
                "SELECT status FROM rules WHERE id='r1'"
            )["status"],
            "superseded"
        )

    def test_frost_alert_is_deduplicated_and_sms_sent_once(self):
        h = self.farmer()
        self.farm(h)
        ops = self.login("900")

        r1 = self.c.post(
            "/api/v1/admin/run-cycle",
            headers=ops
        ).get_json()

        r2 = self.c.post(
            "/api/v1/admin/run-cycle",
            headers=ops
        ).get_json()

        self.assertEqual(
            (r1["sms_sent"], r2["sms_sent"], r2["alerts_changed"]),
            (1, 0, [])
        )

        self.assertEqual(
            len(D.rows(self.db, "SELECT * FROM alerts")),
            1
        )

        self.assertIn("Frost risk", self.sms.sent[0][1])

    def test_no_consent_means_no_sms(self):
        h = self.farmer()
        self.farm(h)

        self.c.put(
            "/api/v1/me/consents",
            json={
                "channel": "sms",
                "granted": False
            },
            headers=h
        )

        self.c.post(
            "/api/v1/admin/run-cycle",
            headers=self.login("900")
        )

        self.assertEqual(self.sms.sent, [])

    def test_bounded_retry_then_failed(self):
        h = self.farmer()
        self.farm(h)

        self.sms.fail_next = ["transient"] * 5
        ops = self.login("900")

        for _ in range(4):
            self.c.post(
                "/api/v1/admin/run-cycle",
                headers=ops
            )

        n = D.one(
            self.db,
            "SELECT * FROM notifications WHERE channel='sms'"
        )

        self.assertEqual(
            (n["status"], n["retries"]),
            ("failed", 3)
        )

    def test_emergency_mode_pauses_noncritical(self):
        h = self.farmer()
        self.farm(h)
        ops = self.login("900")

        self.assertEqual(
            self.c.post(
                "/api/v1/admin/emergency",
                headers=ops,
                json={"enabled": True}
            ).status_code,
            422
        )

        self.c.post(
            "/api/v1/admin/emergency",
            headers=ops,
            json={
                "enabled": True,
                "reason": "bad rule"
            }
        )

        self.c.post(
            "/api/v1/admin/run-cycle",
            headers=ops
        )

        self.assertEqual(self.sms.sent, [])

    def test_hail_not_monitored_is_explicit_and_never_inferred_from_rain(self):
        self.prov.scenario = "rain"

        h = self.farmer()
        fid = self.farm(h)

        self.c.post(
            "/api/v1/admin/run-cycle",
            headers=self.login("900")
        )

        hz = [
            r for r in self.c.get(
                f"/api/v1/farms/{fid}/risks",
                headers=h
            ).get_json()["risks"]
            if r["hazard"] == "hail"
        ][0]

        self.assertEqual(hz["status"], "not_monitored")

        self.assertFalse(
            D.one(
                self.db,
                "SELECT 1 FROM alerts WHERE hazard='hail'"
            )
        )

    def test_official_hail_warning_says_possible(self):
        self.prov.scenario = "hail"

        h = self.farmer()
        self.farm(h)

        self.c.post(
            "/api/v1/admin/run-cycle",
            headers=self.login("900")
        )

        self.assertIn(
            "OFFICIAL WARNING: possible hail",
            self.sms.sent[0][1]
        )

    def test_site_and_demo_scenario(self):
        self.assertIn(
            b"KhetiWeather",
            self.c.get("/").data
        )

        h = self.farmer()

        self.assertEqual(
            self.c.post(
                "/api/v1/dev/scenario",
                json={"scenario": "heat"},
                headers=h
            ).status_code,
            200
        )

        self.assertEqual(
            self.c.post(
                "/api/v1/dev/scenario",
                json={"scenario": "bogus"},
                headers=h
            ).status_code,
            400
        )

    def test_audit_is_append_only(self):
        D.run(
            self.db,
            "INSERT INTO audit(actor,action,ts) VALUES('a','x','t')"
        )

        with self.assertRaises(sqlite3.DatabaseError):
            D.run(
                self.db,
                "DELETE FROM audit"
            )


if __name__ == "__main__":
    unittest.main()
