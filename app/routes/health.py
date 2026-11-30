from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

router = APIRouter()


@router.get("/healthz", include_in_schema=False)
@router.get("/livez", include_in_schema=False)
def liveness() -> dict[str, str]:
    """Liveness: the process answers. Reveals nothing about configuration or version."""
    return {"status": "ok"}


@router.get("/readyz", include_in_schema=False)
def readiness(request: Request) -> JSONResponse:
    """Readiness: the database answers a trivial query and the app is not shutting down. Used by the container health check
    and by operators; it never exposes the error text."""
    if getattr(request.app.state, "shutting_down", False):
        return JSONResponse({"status": "shutting_down"}, status_code=503)
    try:
        with request.app.state.engine.connect() as conn:
            conn.execute(text("select 1"))
    except Exception:  # noqa: BLE001 - any failure means "not ready"; details stay in the operator's log
        return JSONResponse({"status": "database_unavailable"}, status_code=503, headers={"Retry-After": "5"})
    return JSONResponse({"status": "ready"})
