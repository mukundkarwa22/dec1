
from pydantic import BaseModel, Field
from typing import Optional, List

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: str = Field(..., example="FINISHED")
    per_piece_rate: float = Field(..., example=12.5)
    raw_material_per_piece: float = Field(..., example=4.0)

class OrderItem(BaseModel):
    product_id: str = Field(..., example="product-uuid")
    quantity: int = Field(..., example=2)

class OrderCreate(BaseModel):
    customer_name: str = Field(..., example="Acme Corp")
    items: List[OrderItem]
