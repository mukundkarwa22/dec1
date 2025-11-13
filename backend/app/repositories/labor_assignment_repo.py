
from ..db import db

async def create_assignment(doc):
    await db.labor_assignments.insert_one(doc)

async def get_assignment(assignment_id):
    return await db.labor_assignments.find_one({"id": assignment_id})

async def update_assignment(assignment_id, update_fields):
    await db.labor_assignments.update_one({"id": assignment_id}, {"$set": update_fields})
