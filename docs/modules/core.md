# Modul Core

Inti ringan stdlib-only. Semua atribut publik diekspor lazy sehingga
`import PythonMoonAPI.core` tidak menarik dependensi berat.

- Error hierarchy + `exit_code_for` (CORE-05, CORE-08)
- Lazy import + `require_extra` (CORE-01)
- Plugin discovery via entry points (CORE-02)
- Cleanup stack (CORE-03), scoped patch (CORE-04)
- Propagasi contextvars ke thread/task (CORE-06)
- Task supervisor (CORE-11)
- Multiprocessing `spawn`/`forkserver` (CORE-13)
- Versi runtime (CORE-09), resource importlib (CORE-10)
- Tanpa mutable default (CORE-12)

::: PythonMoonAPI.core
