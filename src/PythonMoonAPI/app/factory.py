"""Factory FastAPI dengan lifespan, health check, DI, dan graceful shutdown."""

from __future__ import annotations

import inspect
from collections.abc import AsyncGenerator, Callable, Sequence
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from PythonMoonAPI.app.di import Container
from PythonMoonAPI.app.health import DependencyCheck, Readiness
from PythonMoonAPI.app.lifecycle import run_initializers
from PythonMoonAPI.app.settings import MoonConfig, load_settings
from PythonMoonAPI.app.shutdown import ShutdownController

__all__ = ["create_app"]


def create_app(
    *,
    settings: MoonConfig | None = None,
    checks: Sequence[DependencyCheck] = (),
    initializers: Sequence[Callable[[], Any]] = (),
    cleanups: Sequence[Callable[[], Any]] = (),
    container: Container | None = None,
    readiness_timeout: float = 2.0,
    init_timeout: float = 10.0,
    shutdown_timeout: float = 10.0,
) -> FastAPI:
    """Bangun instance FastAPI dengan endpoint /live, /ready, dan lifespan terkelola."""
    resolved_settings = settings if settings is not None else load_settings(env_file=None)
    readiness = Readiness(checks, timeout=readiness_timeout)
    shutdown_ctrl = ShutdownController(timeout=shutdown_timeout)
    di_container = container if container is not None else Container()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        app.state.settings = resolved_settings
        app.state.container = di_container
        app.state.shutdown = shutdown_ctrl
        await run_initializers(initializers, timeout=init_timeout)
        try:
            yield
        finally:

            async def _full_cleanup() -> None:
                for fn in cleanups:
                    res = fn()
                    if inspect.isawaitable(res):
                        await res
                await di_container.close()

            await shutdown_ctrl.shutdown(cleanup=_full_cleanup, timeout=shutdown_timeout)

    app = FastAPI(title=resolved_settings.app.name, lifespan=lifespan)

    @app.get("/live")
    async def live() -> dict[str, str]:
        return {"status": "alive"}

    @app.get("/ready")
    async def ready() -> JSONResponse:
        report = await readiness.check()
        status_code = 200 if report.ready else 503
        return JSONResponse(status_code=status_code, content=report.to_dict())

    return app
