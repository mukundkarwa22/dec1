
from fastapi import APIRouter, HTTPException, Response, Request, Depends
from ..utils.jwt import create_access_token, create_access_token as _create_access_token
from ..utils.jwt import create_access_token as create_access_token_local
import jwt
from ..config import SECRET_KEY, REFRESH_TOKEN_DAYS, COOKIE_SECURE
from ..db import db
from ..models import User, UserLogin
from datetime import datetime, timedelta, timezone
import uuid

router = APIRouter(prefix="/auth", tags=["Auth"])

@router.post("/login", summary="Login user", description="Authenticate user and return access token (refresh token in httpOnly cookie).")
async def login(user_data: UserLogin, response: Response):
    user = await db.users.find_one({"username": user_data.username})
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    # verify password
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    if not pwd_context.verify(user_data.password, user.get("password_hash","")):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    access_token = create_access_token_local({"sub": user["username"]})
    # create refresh token
    jti = str(uuid.uuid4())
    refresh_payload = {"sub": user["username"], "jti": jti, "iat": datetime.utcnow().timestamp()}
    exp = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_DAYS)
    refresh_payload["exp"] = exp
    refresh_token = jwt.encode(refresh_payload, SECRET_KEY, algorithm="HS256")
    # store refresh token meta
    await db.refresh_tokens.insert_one({"jti": jti, "username": user["username"], "expires_at": exp.isoformat(), "revoked": False, "created_at": datetime.utcnow().isoformat()})
    secure_flag = COOKIE_SECURE
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((exp - datetime.utcnow()).total_seconds())
    )
    user_safe = dict(user)
    user_safe.pop("password_hash", None)
    return {"access_token": access_token, "token_type": "bearer", "user": user_safe}

@router.post("/refresh", summary="Refresh access token", description="Rotate refresh token and return new access token")
async def refresh_token(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username or not jti:
            raise HTTPException(status_code=401, detail="Invalid refresh token")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    # check db
    doc = await db.refresh_tokens.find_one({"jti": jti})
    if not doc or doc.get("revoked"):
        raise HTTPException(status_code=401, detail="Refresh token revoked or invalid")
    # rotate
    await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})
    new_jti = str(uuid.uuid4())
    exp = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_DAYS)
    new_payload = {"sub": username, "jti": new_jti, "iat": datetime.utcnow().timestamp(), "exp": exp}
    new_refresh = jwt.encode(new_payload, SECRET_KEY, algorithm="HS256")
    await db.refresh_tokens.insert_one({"jti": new_jti, "username": username, "expires_at": exp.isoformat(), "revoked": False, "created_at": datetime.utcnow().isoformat()})
    secure_flag = COOKIE_SECURE
    response.set_cookie(
        key="refresh_token",
        value=new_refresh,
        httponly=True,
        secure=secure_flag,
        samesite="lax",
        path="/auth/refresh",
        expires=int((exp - datetime.utcnow()).total_seconds())
    )
    access_token = create_access_token_local({"sub": username})
    return {"access_token": access_token, "token_type": "bearer"}

@router.post("/logout", summary="Logout user", description="Revoke refresh token and clear cookie")
async def logout(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if token:
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            jti = payload.get("jti")
            if jti:
                await db.refresh_tokens.update_one({"jti": jti}, {"$set": {"revoked": True}})
        except Exception:
            pass
    response.delete_cookie("refresh_token", path="/auth/refresh")
    return {"detail": "Logged out"}
