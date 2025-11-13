
from fastapi import APIRouter, Depends
from ..repositories.stock_repo import get_stock_overview
from typing import List

router = APIRouter(prefix="", tags=["General"]))

@router.get("/stock", response_model=List[dict])
async def stock_overview():
    return await get_stock_overview()
