
from ..db import db

async def get_stock_overview():
    # naive aggregation: join product info manually
    products = await db.products.find().to_list(1000)
    stocks = await db.stock.find().to_list(1000)
    prod_map = {p['id']: p for p in products}
    overview = []
    for s in stocks:
        p = prod_map.get(s.get('product_id'))
        overview.append({
            "product_id": s.get("product_id"),
            "quantity": s.get("quantity", 0),
            "product": p
        })
    return overview
