from ..utils.auth import requires_role
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from ..db import db
from ..models import Product, ProductCreate
from typing import List

router = APIRouter(prefix="", tags=["General"])

@router.post("/products", response_model=Product, summary="Create a product", description="Admins can create a new product.")
async def create_product(product_data: ProductCreate, user=Depends(requires_role("ADMIN"))):
    existing = await db.products.find_one({"code": product_data.code})
    if existing:
        raise HTTPException(status_code=400, detail="Product code already exists")
    prod = product_data.dict()
    prod["id"] = prod.get("id") or str(__import__("uuid").uuid4())
    prod["created_at"] = datetime.utcnow().isoformat()
    await db.products.insert_one(prod)
    # initialize stock
    stock = {"product_id": prod["id"], "quantity": 0}
    await db.stock.insert_one(stock)
    return prod

@router.get("/products", response_model=List[Product], summary="List products", description="Returns list of products.")
async def list_products():
    prods = await db.products.find().to_list(1000)
    return prods
