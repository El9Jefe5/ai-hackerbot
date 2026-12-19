# ADR-008: Frontend authentication via httpOnly cookie and a server-side proxy
**Status:** Accepted
**Decision:** The Next.js app never exposes the API JWT to browser JavaScript. Login happens in a Next.js route handler that calls the API, then stores the token in an `httpOnly; Secure; SameSite=Lax` cookie. Pages and route handlers read the cookie server-side and call the API with `Authorization: Bearer`.
**Why:** A token in `localStorage` is stolen by any XSS. An httpOnly cookie cannot be read by scripts. Because the browser only ever talks to the Next.js origin, the API needs no CORS configuration and no public cross-origin surface.
**Trade-offs:** A thin proxy layer to maintain, and cookie sessions need CSRF consideration: SameSite=Lax plus JSON-only mutations covers the demo. The API itself stays stateless and bearer-based, so other clients are unaffected.
