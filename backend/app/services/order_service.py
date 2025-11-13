
from ..repositories.order_repo import create_order, get_order, list_orders
from datetime import datetime, timezone

async def create_new_order(order_doc):
    order_doc.setdefault("id", str(__import__("uuid").uuid4()))
    order_doc.setdefault("order_date", datetime.now(timezone.utc).isoformat())
    await create_order(order_doc)
    return order_doc

async def get_order_details(order_id):
    return await get_order(order_id)

async def get_orders_list():
    return await list_orders()
