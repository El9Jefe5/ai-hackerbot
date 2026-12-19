# Threat model (M1-M4a)
| Threat | Mitigation |
|---|---|
| Scanning third-party assets | Verified ownership + scope guard + audit log |
| SSRF / cloud metadata via target field | Permanent block list |
| DNS rebinding after approval | Resolve at run time, re-check every IP, scan the vetted IP (ADR-005) |
| Argument injection into nmap | Profile names only, fixed argv, no shell, strict target validation |
| Prompt injection from scanned content | No tools, deterministic severity, validated output (ADR-006) |
| Markdown/HTML injection via banners | Escaped in reports |
| LLM key theft via compromised scanner | Key lives only in the analyst, which has no lab access (ADR-007) |
| Cross-tenant data access | Owner-scoped queries, 404 on foreign IDs |
| Credential stuffing / brute force | Per-IP rate limits on login and register, scrypt hashes |
| Abuse of the public site (free scans, spam accounts) | Read-only demo: `viewer` RBAC, registration off, synthetic data (ADR-009) |
| Token theft via XSS | httpOnly cookie, token never reaches browser JS (ADR-008) |
| Clickjacking / MIME sniffing on API responses | `X-Frame-Options: DENY`, `nosniff`, restrictive CSP |
| Spoofed client IP defeating rate limits | `X-Forwarded-For` trusted only behind our own proxy |
| Lab breakout | `internal: true` network, non-root workers, `cap_drop: ALL` |
