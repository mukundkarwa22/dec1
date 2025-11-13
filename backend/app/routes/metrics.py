
from fastapi import APIRouter
from ..utils.metrics import metrics_endpoint

router = APIRouter(prefix="", tags=["Metrics"])

@router.get("/metrics")
async def metrics():
    return metrics_endpoint()
