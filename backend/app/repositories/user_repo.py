
from ..db import db

async def get_user_by_username(username: str):
    return await db.users.find_one({"username": username})
