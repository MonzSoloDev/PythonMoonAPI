# Modul Logs

Logging terpusat berbasis structlog + stdlib logging.

- JSON satu baris di produksi (LOG-09), default stderr (LOG-07)
- Sanitasi log injection (LOG-01), redaksi token/password/header (LOG-11)
- Request ID via contextvars (LOG-05)
- Sampling dan batas volume (LOG-06)
- Non-blocking QueueHandler + listener (LOG-03)
- Idempoten tanpa handler ganda (LOG-04), level runtime (LOG-10)
- Aman multiprocessing (LOG-02), kompatibel logrotate (LOG-12)
- Existing logger tidak dinonaktifkan (LOG-13)

```python
from PythonMoonAPI.logs import configure_logging, get_logger

handle = configure_logging("INFO", json_output=True)
log = get_logger("demo")
log.info("halo", token="rahasia")
handle.close()
```

::: PythonMoonAPI.logs
