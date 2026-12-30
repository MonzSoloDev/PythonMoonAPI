# Referensi API

Referensi dihasilkan dari docstring Google style dengan mkdocstrings.

## Core

::: PythonMoonAPI.core
    options:
      members:
        - MoonAPIError
        - ConfigError
        - ValidationMoonError
        - AuthError
        - NotFoundError
        - TimeoutMoonError
        - ExternalServiceError
        - RateLimitError
        - exit_code_for
        - get_version
        - run_in_thread
        - scoped_patch
        - TaskSupervisor

## Logs

::: PythonMoonAPI.logs
    options:
      members:
        - configure_logging
        - get_logger
        - set_level
        - sanitize_text
        - redact_sensitive

Modul lain didokumentasikan di halaman masing-masing pada folder `modules/`:

- [HTTP](modules/http.md)
- [Database](modules/database.md)
- [App](modules/app.md)
- [Auth](modules/auth.md)
- [Encryptor](modules/encryptor.md)
- [Generator](modules/generator.md)
- [Downloader](modules/downloader.md)
- [Converter](modules/converter.md)
- [AI](modules/ai.md)
- [MCP](modules/mcp.md)
- [Bot](modules/bot.md)
