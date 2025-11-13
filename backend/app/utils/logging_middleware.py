
import time
import logging
import uuid
from fastapi import Request
try:
    from .metrics import record_request
except Exception:
    record_request = None

from fastapi.responses import JSONResponse

logger = logging.getLogger("decoflow")
logger.setLevel(logging.INFO)
if not logger.handlers:
    ch = logging.StreamHandler()
    formatter = logging.Formatter('[%(asctime)s] [%(levelname)s] %(message)s')
    ch.setFormatter(formatter)
    logger.addHandler(ch)

async def request_logger(request: Request, call_next):
    request_id = str(uuid.uuid4())[:8]
    start = time.time()
    try:
        # read request body safely (may be empty)
        body = await request.body()
        logger.info(f"[RID:{request_id}] --> {request.method} {request.url.path} body={body[:200]!r}")
    except Exception:
        logger.info(f"[RID:{request_id}] --> {request.method} {request.url.path} (body unreadable)")
    response = await call_next(request)
    process_time = (time.time() - start) * 1000
    logger.info(f"[RID:{request_id}] <-- {request.method} {request.url.path} status={response.status_code} time={process_time:.2f}ms")
    try:
        if record_request:
            record_request(request.method, request.url.path, response.status_code, process_time/1000.0)
    except Exception:
        pass

    return response
