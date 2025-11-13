
from ..db import db
import uuid
from datetime import datetime

async def create_laborer(laborer_data: dict):
    laborer = laborer_data.copy()
    laborer['id'] = laborer.get('id') or str(uuid.uuid4())
    laborer['created_at'] = datetime.utcnow().isoformat()
    laborer['is_active'] = True
    await db.laborers.insert_one(laborer)
    return laborer

async def list_laborers():
    laborers = await db.laborers.find({"is_active": True}).to_list(1000)
    return laborers
