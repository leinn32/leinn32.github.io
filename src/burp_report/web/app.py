"""FastAPI application factory for the dashboard."""

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from burp_report.config import STATIC_DIR
from burp_report.db.session import init_db


def create_app() -> FastAPI:
    init_db()

    app = FastAPI(title="Burp Report Dashboard", docs_url="/api/docs")

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    from burp_report.web.routes.dashboard import router as dashboard_router
    from burp_report.web.routes.api import router as api_router

    app.include_router(dashboard_router)
    app.include_router(api_router, prefix="/api")

    return app
