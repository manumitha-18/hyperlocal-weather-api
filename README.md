# Hyperlocal Micro-Weather & Frost/Hail Alert API (MVP core)

Implements the MVP core of PRD v2.1: shared REST API, separate Admin & Monitoring Portal, rules-based risk engine, alert lifecycle, SMS pipeline (mock adapter).

## Run
```
pip install -r requirements.txt
python seed.py                         # demo users, farm, DEMO rules
WX_SCENARIO=frost python -m weather.app   # scenarios: calm|frost|rain|heat|hail  (synthetic data)
python -m unittest discover -s tests -v   # 19 tests
```
Open http://localhost:8000 : **new users click "Create account"** (phone, password, confirm code; in demo mode the code is shown on screen), add their farm, and see a dashboard with charts. Staff sign in on the same page (`9000000002` / `opsadmin123`) and get the admin dashboard.
Farmer flow: `POST /api/v1/auth/register` -> `verify` (dev mode returns the OTP) -> `login` -> `POST /farms` -> `PUT /me/consents` -> forecast / risks / alerts.
Seed logins: farmer `9000000001/farmer1234`, reviewer `9000000003/review1234`, auditor `9000000004/auditor1234`, super admin `9000000005/superadmin1`.

## Layout
- `weather/db.py` schema (append-only audit via triggers) | `weather/engine.py` ingestion, freshness, rule engine, hail policy, alerts, notifications | `weather/app.py` API + RBAC | `weather/admin.html` admin portal | `tests/` PRD boundary tests.

## PRD coverage
| Area | Status |
|---|---|
| IAM (register/verify/login/RBAC/consent), farm registry, crop profile (unknown stays NULL) | Done (FR-IAM, FR-FARM) |
| Provider adapter, per-grid-cell fetch, freshness, quarantine on bad payload | Done with **mock** provider (FR-WX) |
| Rain/heat/frost/spray rules, reason codes, rule version, insufficient-data state, no false low risk | Done (FR-RISK-01..08) |
| Hail: official-warning only, monitored / not_monitored status, "possible hail" wording check | Done (FR-RISK-09/10) |
| Dedupe, material change (severity or >60 min shift), expiry, consent + quiet hours, bounded retry, idempotency keys | Done (FR-ALT) |
| Admin: provider health, notifications, rule draft/approve/supersede, audit, emergency mode | Done (FR-ADM-01..04,06,08) |

## Not built yet (honest gaps)
Field Officer, Intelligence and Developer apps; Farmer mobile UI; community reports; escalation timers (FR-ALT-08); webhooks; MFA; spray/informational alerts; real IMD/commercial adapter and real SMS gateway; PostgreSQL/PostGIS, queue and Redis (SQLite + synchronous worker used for the MVP). Demo thresholds in `seed.py` are placeholders, **not agronomic advice**: the agronomy reviewer must supply and approve real values. Set `WX_SECRET` and `WX_DEV=0` outside local use.
