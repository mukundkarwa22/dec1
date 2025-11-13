from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime
from enum import Enum
import uuid

# Enums
class UserRole(str, Enum):
    ADMIN = "admin"
    MANAGER = "manager"
    OPERATOR = "operator"

class ProductType(str, Enum):
    RAW_MATERIAL = "raw_material"
    FINISHED = "finished"
    SEMI_FINISHED = "semi_finished"

class OrderStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    CANCELLED = "cancelled"

class AssignmentStatus(str, Enum):
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    PAID = "paid"

# User Models
class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str = Field(..., example="Red Toran")
    role: UserRole
    created_at: datetime = Field(default_factory=datetime.utcnow)

class UserCreate(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str
    role: UserRole

class UserLogin(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str

# Product Models
class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float  # weight in grams
    created_at: datetime = Field(default_factory=datetime.utcnow)

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

# Stock Models
class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=datetime.utcnow)

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

# Order Models
class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=datetime.utcnow)
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

# Laborer Models
class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=datetime.utcnow)

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

# Labor Assignment Models
class LaborAssignment(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    laborer_id: str
    product_id: str
    material_weight_given: float  # in grams
    pieces_expected: int
    pieces_completed: int = 0
    payment_due: float = 0.0
    payment_made: float = 0.0
    status: AssignmentStatus = AssignmentStatus.ASSIGNED
    assigned_date: datetime = Field(default_factory=datetime.utcnow)
    completed_date: Optional[datetime] = None

class LaborAssignmentCreate(BaseModel):
    laborer_id: str
    product_id: str
    material_weight_given: float
    pieces_expected: int

class LaborAssignmentUpdate(BaseModel):
    pieces_completed: Optional[int] = None
    payment_made: Optional[float] = None
    status: Optional[AssignmentStatus] = None