# Modul Auth

Mencakup AUTH-01..13: cookie `Secure`/`HttpOnly`/`SameSite` + CSRF, rotasi session ID,
anti account enumeration, OTP/MFA single-use TTL, refresh token rotation, reset token
acak-hash-TTL-single-use, rate limit + lockout login, WebAuthn challenge single-use,
rotasi signing key JWT dengan `kid`, logout cabut seluruh family, JWT algorithm lock +
`aud`/`iss`/`exp`, OAuth `state` + PKCE S256 + exact `redirect_uri`, dan reset link dari
base URL config + validasi Host header.

::: PythonMoonAPI.auth
