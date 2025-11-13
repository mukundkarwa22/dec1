
"""Seed script for DecoFlow.

Run:
    python migrations/seed.py --mongo <mongo_url>

This script uses motor to connect and populate essential collections:
- roles / initial users
- sample products
"""
import asyncio
import os
from motor.motor_asyncio import AsyncIOMotorClient
from datetime import datetime, timezone
from passlib.context import CryptContext
import argparse
import uuid

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

async def seed(mongo_url):
    client = AsyncIOMotorClient(mongo_url)
    db = client.get_default_database()
    # create users
    admin = {
        "id": str(uuid.uuid4()),
        "username": "admin",
        "role": "ADMIN",
        "password_hash": pwd_context.hash("Admin@123"),
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    manager = {
        "id": str(uuid.uuid4()),
        "username": "manager",
        "role": "MANAGER",
        "password_hash": pwd_context.hash("Pass@123"),
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    worker = {
        "id": str(uuid.uuid4()),
        "username": "worker",
        "role": "WORKER",
        "password_hash": pwd_context.hash("Pass@123"),
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.users.insert_one(admin)
    await db.users.insert_one(manager)
    await db.users.insert_one(worker)
    # sample product
    prod = {
        "id": str(uuid.uuid4()),
        "code": "P-SEED-001",
        "name": "Seed Product",
        "type": "FINISHED",
        "per_piece_rate": 10.0,
        "raw_material_per_piece": 3.0,
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    await db.products.insert_one(prod)
    print("Seeding complete.")

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("--mongo", default=os.environ.get("MONGO_URL", "mongodb://localhost:27017/decoflow"))
    args = parser.parse_args()
    asyncio.get_event_loop().run_until_complete(seed(args.mongo))
