
import motor.motor_asyncio
from .config import MONGO_URL
client = motor.motor_asyncio.AsyncIOMotorClient(MONGO_URL)
db = client.get_default_database()
