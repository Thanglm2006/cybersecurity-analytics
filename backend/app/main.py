from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.dashboard_routes import router as dashboard_router
from backend.app.api.deps import FilterValidationError
from backend.app.api.fuzzy_routes import router as fuzzy_router
from backend.app.api.routes import router
from backend.app.api.tcn_routes import router as tcn_router
from backend.app.core.config import get_settings
from backend.app.repositories.postgres import PostgresRepository

logger = logging.getLogger("unsw_soc_api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    repository = app.state.repository
    await repository.start()
    yield
    await repository.close()


def create_app(repository=None) -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="UNSW-NB15 SOC API", version="1.0.0", lifespan=lifespan)
    app.state.repository = repository or PostgresRepository(settings)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Content-Type", "X-Filename"],
    )

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        started = time.perf_counter()
        response = await call_next(request)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        logger.info("%s %s -> %s (%.2f ms)", request.method, request.url.path, response.status_code, latency_ms)
        response.headers["X-Process-Time-Ms"] = str(latency_ms)
        return response

    @app.get("/healthz", tags=["health"])
    async def healthz():
        return {"status": "ok"}

    @app.get("/readyz", tags=["health"])
    async def readyz(request: Request):
        if not await request.app.state.repository.ready():
            return JSONResponse(status_code=503, content={"status": "not_ready"})
        return {"status": "ready"}

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={"code": "VALIDATION_ERROR", "message": "Invalid request", "details": exc.errors()},
        )

    @app.exception_handler(FilterValidationError)
    async def filter_validation_error(_: Request, exc: FilterValidationError):
        return JSONResponse(
            status_code=422,
            content={"code": "VALIDATION_ERROR", "message": exc.message, "details": None},
        )

    @app.exception_handler(Exception)
    async def unhandled_error(_: Request, exc: Exception):
        logger.exception("Unhandled API error: %s", exc)
        return JSONResponse(
            status_code=503,
            content={"code": "DATABASE_UNAVAILABLE", "message": "Warehouse query failed", "details": None},
        )

    app.include_router(router)
    app.include_router(dashboard_router)
    app.include_router(fuzzy_router)
    app.include_router(tcn_router)
    return app


app = create_app()
