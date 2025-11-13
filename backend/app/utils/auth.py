
from fastapi import Depends, HTTPException
from .jwt import verify_token
from ..repositories.user_repo import get_user_by_username  # we will create user_repo next

async def get_current_user(username: str = Depends(verify_token)):
    from ..db import db
    user = await db.users.find_one({"username": username})
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

def requires_role(role: str):
    async def role_checker(user=Depends(get_current_user)):
        if user.get("role") != role:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user
    return role_checker
