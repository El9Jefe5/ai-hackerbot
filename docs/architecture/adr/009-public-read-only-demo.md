# ADR-009: Public deployment is a read-only demo
**Status:** Accepted
**Context:** A public site where strangers can trigger scans is an abuse risk even against a lab, and costs money.
**Decision:**
1. `DEMO_MODE=true` seeds a `viewer` account with **synthetic** assessments (recorded-style nmap XML pushed through the real parser, scoring, LangGraph pipeline and report renderer, rules-only, no LLM key).
2. Visitors enter via `POST /auth/demo` (no credentials). Read-only is enforced by **RBAC** (`viewer` fails the `analyst/admin` check on every write endpoint), not by scattered flags.
3. Registration returns 403 in demo mode; `/auth/demo` returns 404 outside it.
4. Rate limits on login, register, demo and assessment creation; security headers (nosniff, DENY, CSP) on all API responses.
5. Live scanning stays available through the documented `docker compose up` against the local lab.
**Trade-offs:** The live site shows recorded data, so it demonstrates the product and the engineering but not a live scan; the README says so plainly. The rate limiter is in-process (per replica, reset on restart); scaling out means moving counters to Redis. `X-Forwarded-For` is trusted only when `TRUST_PROXY_HEADERS=true`, because otherwise it is attacker-controlled.
