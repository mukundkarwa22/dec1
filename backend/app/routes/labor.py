
from fastapi import APIRouter, Depends, HTTPException
from ..repositories.labor_repo import create_laborer, list_laborers
from ..models import Laborer, LaborerCreate
from typing import List

router = APIRouter(prefix="", tags=["General"]))

@router.post("/laborers", response_model=Laborer)
async def create_laborer_endpoint(laborer_data: LaborerCreate):
    laborer = await create_laborer(laborer_data.dict())
    return laborer

@router.get("/laborers", response_model=List[Laborer])
async def get_laborers_endpoint():
    return await list_laborers()
