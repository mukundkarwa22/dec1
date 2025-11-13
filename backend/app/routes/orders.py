from ..utils.auth import requires_role

from fastapi import APIRouter, HTTPException, Depends
from ..services.order_service import create_new_order, get_order_details, get_orders_list
from ..utils.jwt import verify_token

router = APIRouter(prefix="", tags=["Orders"])

@router.post("/orders", summary="Create order", description="Create a new customer order with items.")
async def create_order(order: dict, username: str = Depends(verify_token), user=Depends(requires_role("MANAGER"))):
    try:
        res = await create_new_order(order)
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/orders", summary="List orders", description="Return list of orders.")
async def list_orders(username: str = Depends(verify_token)):
    try:
        res = await get_orders_list()
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/orders/{order_id}", summary="Get order", description="Return details for order by id.")
async def get_order(order_id: str, username: str = Depends(verify_token)):
    try:
        res = await get_order_details(order_id)
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
