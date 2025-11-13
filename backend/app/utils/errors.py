
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse
import traceback
import logging

logger = logging.getLogger("decoflow")

async def handle_exception(request: Request, exc: Exception):
    # HTTPException - return its status and detail
    if isinstance(exc, HTTPException):
        content = { "status": "error", "message": exc.detail }
        return JSONResponse(status_code=exc.status_code, content=content)
    # ValidationError handled by FastAPI normally; still catch generic exceptions
    tb = traceback.format_exc()
    logger.error("Unhandled exception: %s", tb)
    return JSONResponse(status_code=500, content={"status":"error", "message":"Internal server error"})
