from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime
import uuid


# ---- User
class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str = Field(..., example="Red Toran")
    role: UserRole
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserCreate(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str
    role: UserRole

class UserLogin(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str

class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    code: str = Field(..., example="P-0001")  # T-001, T-002, etc.
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float  # weight in grams
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- UserCreate
class UserCreate(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str
    role: UserRole

class UserLogin(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str

class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    code: str = Field(..., example="P-0001")  # T-001, T-002, etc.
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float  # weight in grams
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- UserLogin
class UserLogin(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str

class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    code: str = Field(..., example="P-0001")  # T-001, T-002, etc.
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float  # weight in grams
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- Product
class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    code: str = Field(..., example="P-0001")  # T-001, T-002, etc.
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float  # weight in grams
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- ProductCreate
class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- Stock
class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- StockUpdate
class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- Laborer
class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- LaborerCreate
class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- LaborAssignment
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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- LaborAssignmentCreate
class LaborAssignmentCreate(BaseModel):
    laborer_id: str
    product_id: str
    material_weight_given: float
    pieces_expected: int

class LaborAssignmentUpdate(BaseModel):
    pieces_completed: Optional[int] = None
    payment_made: Optional[float] = None
    status: Optional[AssignmentStatus] = None

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- LaborAssignmentUpdate
class LaborAssignmentUpdate(BaseModel):
    pieces_completed: Optional[int] = None
    payment_made: Optional[float] = None
    status: Optional[AssignmentStatus] = None

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- AssignmentStatus
class AssignmentStatus(str, Enum):
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    PAID = "paid"

# Models
class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str = Field(..., example="Red Toran")
    role: UserRole
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserCreate(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str
    role: UserRole

class UserLogin(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str

class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    code: str = Field(..., example="P-0001")  # T-001, T-002, etc.
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float  # weight in grams
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- ProductType
class ProductType(str, Enum):
    TORAN = "toran"
    AKASHKANDIL = "akashkandil"

class OrderStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    DISPATCHED = "dispatched"

class AssignmentStatus(str, Enum):
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    PAID = "paid"

# Models
class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str = Field(..., example="Red Toran")
    role: UserRole
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserCreate(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str
    role: UserRole

class UserLogin(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str

class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    code: str = Field(..., example="P-0001")  # T-001, T-002, etc.
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float  # weight in grams
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()


# ---- UserRole
class UserRole(str, Enum):
    ADMIN = "admin"
    MANAGER = "manager"

class ProductType(str, Enum):
    TORAN = "toran"
    AKASHKANDIL = "akashkandil"

class OrderStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    DISPATCHED = "dispatched"

class AssignmentStatus(str, Enum):
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    PAID = "paid"

# Models
class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str = Field(..., example="Red Toran")
    role: UserRole
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserCreate(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str
    role: UserRole

class UserLogin(BaseModel):
    username: str = Field(..., example="Red Toran")
    password: str

class Product(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    code: str = Field(..., example="P-0001")  # T-001, T-002, etc.
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float  # weight in grams
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ProductCreate(BaseModel):
    code: str = Field(..., example="P-0001")
    name: str = Field(..., example="Red Toran")
    type: ProductType
    per_piece_rate: float
    raw_material_per_piece: float

class Stock(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    product_id: str
    ready_quantity: int = 0
    preparation_quantity: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class StockUpdate(BaseModel):
    product_id: str
    ready_quantity: Optional[int] = None
    preparation_quantity: Optional[int] = None

class Order(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    status: OrderStatus = OrderStatus.PENDING
    order_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expected_delivery: Optional[datetime] = None

class OrderCreate(BaseModel):
    company_name: str = Field(..., example="Red Toran")
    product_id: str
    quantity: int
    expected_delivery: Optional[datetime] = None

class Laborer(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class LaborerCreate(BaseModel):
    name: str = Field(..., example="Red Toran")
    contact: str
    address: str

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
    assigned_date: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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

# Auth helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    """
    Create a JWT access token. Include 'exp' claim.
    - data: payload data (e.g., {"sub": username})
    - expires_delta: timedelta for expiry; if None, uses JWT_EXP_MINUTES env var or 15 minutes
    """
    to_encode = data.copy()
    if expires_delta is None:
        try:
            minutes = int(os.environ.get("JWT_EXP_MINUTES", "15"))
        except Exception:
            minutes = 15
        expires_delta = timedelta(minutes=minutes)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Removed incomplete async statement

# --- Refresh token helpers ---
def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    """Create a JWT refresh token with a unique jti and longer expiry."""
    to_encode = data.copy()
    # jti (JWT ID) for revocation tracking
    jti = str(uuid.uuid4())
    to_encode.update({"jti": jti})
    if expires_delta is None:
        try:
            days = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
        except Exception:
            days = 7
        expires_delta = timedelta(days=days)
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")
    return token, jti

# Removed incomplete async statementdef store_refresh_token(jti: str, username: str = Field(..., example="Red Toran"), expires_at: datetime):
    """Store refresh token metadata in the DB for revocation and rotation."""
    try:
        await db.refresh_tokens.insert_one({
            "jti": jti,
            "username": username,
            "expires_at": expires_at,
            "revoked": False,
            "created_at": datetime.utcnow()
        })
    except Exception as e:
        logger.error("Error storing refresh token: %s", e)

# Removed incomplete async statementdef revoke_refresh_token(jti: str):
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})

# Removed incomplete async statementdef is_refresh_token_valid(jti: str):
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc:
        return False
    if doc.get("revoked"):
        return False
    if doc.get("expires_at") and doc.get("expires_at") < datetime.utcnow():
        return False
    return True

def get_current_user(username: str = Field(..., example="Red Toran") = Depends(verify_token)):
    user = await db.users.find_one({"username": username})
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return User(**user)

# Auth routes
@api_router.post("/auth/register", response_model=User)
# Removed incomplete async statementdef register(user_data: UserCreate):
    # Check if user exists
    existing_user = await db.users.find_one({"username": user_data.username})
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already exists")
    
    # Create user
    hashed_password = get_password_hash(user_data.password)
    user_dict = user_data.dict()
    user_dict.pop('password')
    user_obj = User(**user_dict)
    
    # Store in DB
    user_with_password = user_obj.dict()
    user_with_password['password_hash'] = hashed_password
    await db.users.insert_one(user_with_password)
    
    return user_obj


@api_router.post("/auth/login")
# Removed incomplete async statementdef login(user_data: UserLogin, response: Response):
    # Find user
    user = await db.users.find_one({"username": user_data.username})
    if not user or not verify_password(user_data.password, user['password_hash']):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create access token
    access_token = create_access_token(data={"sub": user['username']})
    # Create refresh token (longer expiry) and store jti
    refresh_token, jti = create_refresh_token(data={"sub": user['username']})
    # Decode to get expiry
    payload = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])
    exp_ts = payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    # Store refresh token metadata in DB
    await store_refresh_token(jti, user['username'], expires_at)
    # Set refresh token as secure httpOnly cookie
    # In development, Secure flag may be False (adjust via env)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at - datetime.utcnow()).total_seconds())
    )
    # Return access token and user (without password)
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": User(**user_safe)}


# Product routes


@api_router.post("/auth/refresh")
# Removed incomplete async statementdef refresh_token(request: Request, response: Response):
    """Refresh access token using refresh token cookie. Rotates refresh token."""
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # Check DB for token validity
    valid = await is_refresh_token_valid(jti)
    if not valid:
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # Issue new access token and rotate refresh token
    access_token = create_access_token(data={"sub": username})
    # Revoke old jti and create a new refresh token
    await revoke_refresh_token(jti)
    new_refresh, new_jti = create_refresh_token(data={"sub": username})
    payload2 = jwt.decode(new_refresh, SECRET_KEY, algorithms=["HS256"])
    exp_ts2 = payload2.get("exp")
    expires_at2 = datetime.fromtimestamp(exp_ts2, tz=timezone.utc) if exp_ts2 else datetime.utcnow() + timedelta(days=int(os.environ.get("REFRESH_TOKEN_DAYS", "7")))
    await store_refresh_token(new_jti, username, expires_at2)
    secure_flag = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((expires_at2 - datetime.utcnow()).total_seconds())
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.post("/auth/logout")
# Removed incomplete async statementdef logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await revoke_refresh_token(jti)
        except Exception:
            pass
    # Clear cookie
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}

@api_router.post("/products", response_model=Product)
# Removed incomplete async statementdef create_product(product_data: ProductCreate, current_user: User = Depends(get_current_user)):
    # Check if product code exists
    existing_product = await db.products.find_one({"code": product_data.code})
    if existing_product:
        raise HTTPException(status_code=400, detail="Product code already exists")
    
    product_obj = Product(**product_data.dict())
    await db.products.insert_one(product_obj.dict())
    
    # Initialize stock for this product
    stock_obj = Stock(product_id=product_obj.id)
    await db.stock.insert_one(stock_obj.dict())
    
    return product_obj

@api_router.get("/products", response_model=List[Product])
# Removed incomplete async statementdef get_products(current_user: User = Depends(get_current_user)):
    products = await db.products.find().to_list(1000)
    return [Product(**product) for product in products]

@api_router.get("/products/{product_id}", response_model=Product)
# Removed incomplete async statementdef get_product(product_id: str, current_user: User = Depends(get_current_user)):
    product = await db.products.find_one({"id": product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**product)

# Stock routes
@api_router.get("/stock", response_model=List[dict])
# Removed incomplete async statementdef get_stock_overview(current_user: User = Depends(get_current_user)):
    # Get stock with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "product_id": 1,
                "ready_quantity": 1,
                "preparation_quantity": 1,
                "updated_at": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        }
    ]
    
    stock_data = await db.stock.aggregate(pipeline).to_list(1000)
    return stock_data

@api_router.put("/stock", response_model=Stock)
# Removed incomplete async statementdef update_stock(stock_data: StockUpdate, current_user: User = Depends(get_current_user)):
    # Find existing stock
    stock = await db.stock.find_one({"product_id": stock_data.product_id})
    if not stock:
        raise HTTPException(status_code=404, detail="Stock not found")
    
    # Update fields
    update_data = {"updated_at": datetime.now(timezone.utc)}
    if stock_data.ready_quantity is not None:
        update_data["ready_quantity"] = stock_data.ready_quantity
    if stock_data.preparation_quantity is not None:
        update_data["preparation_quantity"] = stock_data.preparation_quantity
    
    await db.stock.update_one({"product_id": stock_data.product_id}, {"$set": update_data})
    
    # Return updated stock
    updated_stock = await db.stock.find_one({"product_id": stock_data.product_id})
    return Stock(**updated_stock)

# Order routes
@api_router.post("/orders", response_model=Order)
# Removed incomplete async statementdef create_order(order_data: OrderCreate, current_user: User = Depends(get_current_user)):
    # Verify product exists
    product = await db.products.find_one({"id": order_data.product_id})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    order_obj = Order(**order_data.dict())
    await db.orders.insert_one(order_obj.dict())
    return order_obj

@api_router.get("/orders", response_model=List[dict])
# Removed incomplete async statementdef get_orders(current_user: User = Depends(get_current_user)):
    # Get orders with product details
    pipeline = [
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "company_name": 1,
                "product_id": 1,
                "quantity": 1,
                "status": 1,
                "order_date": 1,
                "expected_delivery": 1,
                "product_code": "$product.code",
                "product_name": "$product.name",
                "product_type": "$product.type"
            }
        },
        {"$sort": {"order_date": -1}}
    ]
    
    orders = await db.orders.aggregate(pipeline).to_list(1000)
    return orders

# Laborer routes
@api_router.post("/laborers", response_model=Laborer)
# Removed incomplete async statementdef create_laborer(laborer_data: LaborerCreate, current_user: User = Depends(get_current_user)):
    laborer_obj = Laborer(**laborer_data.dict())
    await db.laborers.insert_one(laborer_obj.dict())
    return laborer_obj

@api_router.get("/laborers", response_model=List[Laborer])
# Removed incomplete async statementdef get_laborers(current_user: User = Depends(get_current_user)):
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return [Laborer(**laborer) for laborer in laborers]

# Labor Assignment routes
@api_router.post("/labor-assignments", response_model=LaborAssignment)
# Removed incomplete async statementdef create_labor_assignment(assignment_data: LaborAssignmentCreate, current_user: User = Depends(get_current_user)):
    # Verify laborer and product exist
    laborer = await db.laborers.find_one({"id": assignment_data.laborer_id})
    product = await db.products.find_one({"id": assignment_data.product_id})
    
    if not laborer:
        raise HTTPException(status_code=404, detail="Laborer not found")
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Calculate expected payment
    product_obj = Product(**product)
    expected_payment = assignment_data.pieces_expected * product_obj.per_piece_rate
    
    assignment_dict = assignment_data.dict()
    assignment_dict['payment_due'] = expected_payment
    assignment_obj = LaborAssignment(**assignment_dict)
    
    await db.labor_assignments.insert_one(assignment_obj.dict())
    return assignment_obj

@api_router.get("/labor-assignments", response_model=List[dict])
# Removed incomplete async statementdef get_labor_assignments(current_user: User = Depends(get_current_user)):
    # Get assignments with laborer and product details
    pipeline = [
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "laborer_contact": "$laborer.contact",
                "product_code": "$product.code",
                "product_name": "$product.name",
                "per_piece_rate": "$product.per_piece_rate"
            }
        },
        {"$sort": {"assigned_date": -1}}
    ]
    
    assignments = await db.labor_assignments.aggregate(pipeline).to_list(1000)
    return assignments

@api_router.put("/labor-assignments/{assignment_id}", response_model=dict)
# Removed incomplete async statementdef update_labor_assignment(assignment_id: str, update_data: LaborAssignmentUpdate, current_user: User = Depends(get_current_user)):
    # Find assignment
    assignment = await db.labor_assignments.find_one({"id": assignment_id})
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found")
    
    # Build update data
    update_fields = {}
    if update_data.pieces_completed is not None:
        update_fields["pieces_completed"] = update_data.pieces_completed
        
        # Recalculate payment due based on completed pieces
        product = await db.products.find_one({"id": assignment["product_id"]})
        if product:
            update_fields["payment_due"] = update_data.pieces_completed * product["per_piece_rate"]
            
        # If all pieces completed, mark as completed
        if update_data.pieces_completed >= assignment["pieces_expected"]:
            update_fields["status"] = AssignmentStatus.COMPLETED
            update_fields["completed_date"] = datetime.now(timezone.utc)
    
    if update_data.payment_made is not None:
        update_fields["payment_made"] = update_data.payment_made
        # If fully paid, mark as paid
        if update_data.payment_made >= assignment.get("payment_due", 0):
            update_fields["status"] = AssignmentStatus.PAID
    
    if update_data.status is not None:
        update_fields["status"] = update_data.status
    
    # Update assignment
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
    
    # Return updated assignment with details
    pipeline = [
        {"$match": {"id": assignment_id}},
        {
            "$lookup": {
                "from": "laborers",
                "localField": "laborer_id",
                "foreignField": "id",
                "as": "laborer"
            }
        },
        {"$unwind": "$laborer"},
        {
            "$lookup": {
                "from": "products",
                "localField": "product_id",
                "foreignField": "id",
                "as": "product"
            }
        },
        {"$unwind": "$product"},
        {
            "$project": {
                "_id": 0,
                "id": 1,
                "laborer_id": 1,
                "product_id": 1,
                "material_weight_given": 1,
                "pieces_expected": 1,
                "pieces_completed": 1,
                "payment_due": 1,
                "payment_made": 1,
                "status": 1,
                "assigned_date": 1,
                "completed_date": 1,
                "laborer_name": "$laborer.name",
                "product_code": "$product.code",
                "product_name": "$product.name"
            }
        }
    ]
    
    updated_assignments = await db.labor_assignments.aggregate(pipeline).to_list(1)
    return updated_assignments[0] if updated_assignments else {}

# Dashboard stats
@api_router.get("/dashboard/stats")
# Removed incomplete async statementdef get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get basic counts
    total_products = await db.products.count_documents({})
    total_orders = await db.orders.count_documents({})
    pending_orders = await db.orders.count_documents({"status": "pending"})
    total_laborers = await db.laborers.count_documents({"is_active": True})
    active_assignments = await db.labor_assignments.count_documents({"status": {"$in": ["assigned", "in_progress"]}})
    
    # Get total stock ready
    stock_pipeline = [
        {
            "$group": {
                "_id": None,
                "total_ready": {"$sum": "$ready_quantity"},
                "total_preparation": {"$sum": "$preparation_quantity"}
            }
        }
    ]
    stock_stats = await db.stock.aggregate(stock_pipeline).to_list(1)
    total_ready = stock_stats[0]["total_ready"] if stock_stats else 0
    total_preparation = stock_stats[0]["total_preparation"] if stock_stats else 0
    
    return {
        "total_products": total_products,
        "total_orders": total_orders,
        "pending_orders": pending_orders,
        "total_laborers": total_laborers,
        "active_assignments": active_assignments,
        "total_stock_ready": total_ready,
        "total_stock_preparation": total_preparation
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
# Removed incomplete async statementdef shutdown_db_client():
    client.close()

