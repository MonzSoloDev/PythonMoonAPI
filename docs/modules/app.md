# Modul App

FastAPI app factory, konfigurasi, CLI, dan utilitas aplikasi.

Mencakup APP-01..13: graceful shutdown SIGTERM, `/live` dan `/ready`, durable queue,
lifespan non-blocking, feature flag OpenFeature, i18n Babel/gettext, DI scope jelas,
exit code CLI, packaging wheel, circuit breaker + fallback, validasi konfigurasi env
saat startup (`MoonConfig`, prefix `MOON_`), datetime timezone-aware, dan distributed
lock untuk scheduled job.

::: PythonMoonAPI.app
