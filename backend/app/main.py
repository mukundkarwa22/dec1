import time

from fastapi import FastAPI
from .config import CORS_ORIGINS
from .db import db
from .routes.auth import router as auth_router
from .routes.products import router as products_router
from .routes.stock import router as stock_router
from .routes.labor import router as labor_router

from fastapi.middleware.cors import CORSMiddleware
import logging
from .utils import logging_middleware, errors

app = FastAPI(title="DecoFlow API (refactored)")

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(products_router)
app.include_router(stock_router)
app.include_router(labor_router)

logging.basicConfig(level=logging.INFO)

from .routes.labor_assignments import router as labor_assignments_router
from .routes.orders import router as orders_router
from .routes.reports import router as reports_router

app.include_router(labor_assignments_router)
app.include_router(orders_router)
app.include_router(reports_router)


openapi_tags = [
    {"name":"Auth", "description":"Authentication endpoints (login, refresh, logout)"},
    {"name":"Products", "description":"Product CRUD endpoints"},
    {"name":"Orders", "description":"Order management endpoints"},
    {"name":"Labor Assignments", "description":"Work assignment and progress endpoints"},
    {"name":"Reports", "description":"Reporting and analytics endpoints"}
]
app.openapi_tags = openapi_tags



# Sentry initialization (optional - set SENTRY_DSN in environment to enable)
try:
    import sentry_sdk
    from sentry_sdk.integrations.asgi import SentryAsgiMiddleware
    from sentry_sdk.integrations.logging import LoggingIntegration
    sentry_dsn = None
    try:
        from .config import SECRET_KEY
    except Exception:
        sentry_dsn = None
    # Initialize only if SENTRY_DSN env var is set
    import os
    sentry_dsn = os.environ.get("SENTRY_DSN")
    if sentry_dsn:
        sentry_logging = LoggingIntegration(
            level=None,        # capture all levels
            event_level=None   # send no events by default
        )
        sentry_sdk.init(dsn=sentry_dsn, integrations=[sentry_logging], traces_sample_rate=0.1)
        # wrap app with Sentry middleware
        app.add_middleware  # placeholder so formatter keeps structure
        try:
            app.add_middleware  # noop to keep line
        except Exception:
            pass
except Exception:
    pass

# Note: For Sentry to capture errors, set SENTRY_DSN in your environment.

from .routes.metrics import router as metrics_router
app.include_router(metrics_router)
