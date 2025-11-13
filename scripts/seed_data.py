#!/usr/bin/env python3
"""
Seed script to populate the database with initial data for testing
"""

import asyncio
import sys
import os
from pathlib import Path

# Add the backend directory to the Python path
backend_dir = Path(__file__).parent.parent / 'backend'
sys.path.insert(0, str(backend_dir))

from motor.motor_asyncio import AsyncIOMotorClient
from passlib.context import CryptContext
from datetime import datetime, timezone
import uuid

# Load environment variables
from dotenv import load_dotenv
load_dotenv(backend_dir / '.env')

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

async def seed_database():
    # Connect to MongoDB
    mongo_url = os.environ['MONGO_URL']
    db_name = os.environ['DB_NAME']
    
    client = AsyncIOMotorClient(mongo_url)
    db = client[db_name]
    
    print("🌱 Seeding database with initial data...")
    
    # Clear existing data
    await db.users.delete_many({})
    await db.products.delete_many({})
    await db.stock.delete_many({})
    await db.orders.delete_many({})
    await db.laborers.delete_many({})
    await db.labor_assignments.delete_many({})
    
    # Create demo users
    demo_users = [
        {
            "id": str(uuid.uuid4()),
            "username": "admin",
            "password_hash": pwd_context.hash("admin123"),
            "role": "admin",
            "created_at": datetime.now(timezone.utc)
        },
        {
            "id": str(uuid.uuid4()),
            "username": "manager",
            "password_hash": pwd_context.hash("manager123"),
            "role": "manager",
            "created_at": datetime.now(timezone.utc)
        }
    ]
    
    await db.users.insert_many(demo_users)
    print(f"✅ Created {len(demo_users)} demo users")
    
    # Create sample products
    sample_products = []
    
    # Toran products
    toran_names = [
        "Traditional Marigold Toran", "Decorative Rose Toran", "Festival Jasmine Toran",
        "Wedding Special Toran", "Diwali Golden Toran", "Premium Silk Toran",
        "Handcrafted Paper Toran", "Colorful Pom-pom Toran", "Elegant Pearl Toran",
        "Vintage Style Toran"
    ]
    
    for i, name in enumerate(toran_names, 1):
        product = {
            "id": str(uuid.uuid4()),
            "code": f"T-{i:03d}",
            "name": name,
            "type": "toran",
            "per_piece_rate": float(2.0 + (i * 0.5)),  # Rates from 2.5 to 7.5
            "raw_material_per_piece": float(15.0 + (i * 2)),  # Material from 17g to 35g
            "created_at": datetime.now(timezone.utc)
        }
        sample_products.append(product)
    
    # Akashkandil products  
    akashkandil_names = [
        "Classic Round Akashkandil", "Star Shape Akashkandil", "Lotus Design Akashkandil",
        "Peacock Pattern Akashkandil", "Modern Geometric Akashkandil", "Traditional Brass Akashkandil",
        "Colorful Fabric Akashkandil", "LED Compatible Akashkandil", "Miniature Akashkandil",
        "Jumbo Size Akashkandil"
    ]
    
    for i, name in enumerate(akashkandil_names, 1):
        product = {
            "id": str(uuid.uuid4()),
            "code": f"A-{i:03d}",
            "name": name,
            "type": "akashkandil",
            "per_piece_rate": float(3.0 + (i * 0.8)),  # Rates from 3.8 to 11.0
            "raw_material_per_piece": float(25.0 + (i * 3)),  # Material from 28g to 55g
            "created_at": datetime.now(timezone.utc)
        }
        sample_products.append(product)
    
    await db.products.insert_many(sample_products)
    print(f"✅ Created {len(sample_products)} sample products")
    
    # Create stock entries for all products
    stock_entries = []
    for product in sample_products:
        stock = {
            "id": str(uuid.uuid4()),
            "product_id": product["id"],
            "ready_quantity": 50 + (hash(product["id"]) % 100),  # Random stock 50-150
            "preparation_quantity": 20 + (hash(product["id"]) % 50),  # Random prep 20-70
            "updated_at": datetime.now(timezone.utc)
        }
        stock_entries.append(stock)
    
    await db.stock.insert_many(stock_entries)
    print(f"✅ Created stock entries for {len(stock_entries)} products")
    
    # Create sample laborers
    sample_laborers = [
        {
            "id": str(uuid.uuid4()),
            "name": "Ramesh Kumar",
            "contact": "9876543210",
            "address": "Village Patil Nagar, Pune",
            "is_active": True,
            "created_at": datetime.now(timezone.utc)
        },
        {
            "id": str(uuid.uuid4()),
            "name": "Sunita Devi",
            "contact": "9876543211",
            "address": "Shivaji Nagar, Pune",
            "is_active": True,
            "created_at": datetime.now(timezone.utc)
        },
        {
            "id": str(uuid.uuid4()),
            "name": "Ganesh Patil",
            "contact": "9876543212",
            "address": "Karve Nagar, Pune",
            "is_active": True,
            "created_at": datetime.now(timezone.utc)
        },
        {
            "id": str(uuid.uuid4()),
            "name": "Meera Shah",
            "contact": "9876543213",
            "address": "FC Road, Pune",
            "is_active": True,
            "created_at": datetime.now(timezone.utc)
        },
        {
            "id": str(uuid.uuid4()),
            "name": "Rajesh Joshi",
            "contact": "9876543214",
            "address": "Kothrud, Pune",
            "is_active": True,
            "created_at": datetime.now(timezone.utc)
        }
    ]
    
    await db.laborers.insert_many(sample_laborers)
    print(f"✅ Created {len(sample_laborers)} sample laborers")
    
    # Create sample orders
    companies = ["Shree Decorations", "Festival Mart", "Diwali Stores", "Wedding Planners Co", "Celebration Hub"]
    sample_orders = []
    
    for i, company in enumerate(companies):
        # Each company gets 2-3 orders
        for j in range(2 + (i % 2)):
            product = sample_products[i * 2 + j]  # Different products for each order
            order = {
                "id": str(uuid.uuid4()),
                "company_name": company,
                "product_id": product["id"],
                "quantity": 100 + (i * 50) + (j * 25),  # Varying quantities
                "status": ["pending", "in_progress", "completed"][j % 3],
                "order_date": datetime.now(timezone.utc),
                "expected_delivery": None
            }
            sample_orders.append(order)
    
    await db.orders.insert_many(sample_orders)
    print(f"✅ Created {len(sample_orders)} sample orders")
    
    # Create sample labor assignments
    sample_assignments = []
    
    for i, laborer in enumerate(sample_laborers):
        # Each laborer gets 2-3 assignments  
        for j in range(2 + (i % 2)):
            product = sample_products[i * 3 + j]  # Different products
            pieces_expected = 50 + (j * 25)
            pieces_completed = pieces_expected if j == 0 else pieces_expected // 2  # First assignment completed
            
            assignment = {
                "id": str(uuid.uuid4()),
                "laborer_id": laborer["id"],
                "product_id": product["id"],
                "material_weight_given": pieces_expected * product["raw_material_per_piece"],
                "pieces_expected": pieces_expected,
                "pieces_completed": pieces_completed,
                "payment_due": pieces_completed * product["per_piece_rate"],
                "payment_made": (pieces_completed * product["per_piece_rate"]) if j == 0 else 0,
                "status": "paid" if j == 0 else ("completed" if pieces_completed == pieces_expected else "in_progress"),
                "assigned_date": datetime.now(timezone.utc),
                "completed_date": datetime.now(timezone.utc) if j == 0 else None
            }
            sample_assignments.append(assignment)
    
    await db.labor_assignments.insert_many(sample_assignments)
    print(f"✅ Created {len(sample_assignments)} sample labor assignments")
    
    print("\n🎉 Database seeding completed successfully!")
    print("\n📋 Demo Credentials:")
    print("   Username: admin    | Password: admin123")
    print("   Username: manager  | Password: manager123")
    
    client.close()

if __name__ == "__main__":
    asyncio.run(seed_database())