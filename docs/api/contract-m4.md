# API contract used by the dashboard (M4)
All endpoints except `/health`, `/auth/*` need `Authorization: Bearer <jwt>`. Errors are `{"detail": "..."}`.

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/auth/login` | public (10/min/IP) | `{email,password}` → `{access_token}` |
| POST | `/auth/register` | public (5/h/IP), off in demo | create `analyst` |
| POST | `/auth/demo` | demo mode only (30/min/IP) | token for read-only demo viewer |
| GET | `/me` | any | `{id,email,role,demo}` |
| GET | `/dashboard/summary` | any | counts: targets, assessments by status, findings by severity, 5 recent |
| GET | `/targets` · `/assessments` · `/assessments/{id}` · `/assessments/{id}/report` | any (owner-scoped) | read data; report = `{source, markdown, generated_at}` |
| GET | `/audit?limit=50` | any (own entries, max 200) | audit trail |
| POST | `/targets` · `/targets/{id}/verify` · `/assessments` | analyst, admin | writes (403 for `viewer`; assessments 20/h/IP) |
| GET | `/targets/{id}/scope-check` | any | allow/deny decision with reason |

Status values: `queued, running, completed, failed, blocked`. Severities: `info, low, medium, high, critical`.
Findings whose detail contains "unconfirmed" were guessed from the port number and should be badged in the UI.
