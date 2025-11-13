
from ..db import db
import uuid
from datetime import datetime

async def create_product(product_data: dict):
    existing = await db.products.find_one({"code": product_data.get("code")})
    if existing:
        return None
    prod = product_data.copy()
    prod["id"] = prod.get("id") or str(uuid.uuid4())
    prod["created_at"] = datetime.utcnow().isoformat()
    await db.products.insert_one(prod)
    # init stock
    await db.stock.insert_one({"product_id": prod["id"], "quantity": 0})
    return prod

async def list_products():
    cursor = await db.products.find()
    try:
        prods = await cursor.to_list(1000)
        return prods
    except:
        # fallback find implementation
        all_docs = []
        async for d in cursor:
            all_docs.append(d)
        return all_docs
