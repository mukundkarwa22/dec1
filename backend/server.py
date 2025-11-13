# Compatibility wrapper - imports refactored app
from app.main import app

# Expose pwd_context for simulation scripts
from passlib.context import CryptContext
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
