
from ..db import db

async def create_order(doc):
    await db.orders.insert_one(doc)

async def get_order(order_id):
    return await db.orders.find_one({"id": order_id})

async def list_orders():
    cursor = await db.orders.find()
    return await cursor.to_list(1000)
