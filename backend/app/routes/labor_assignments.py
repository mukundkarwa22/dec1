from ..utils.auth import requires_role

from fastapi import APIRouter, HTTPException, Depends
from ..services.labor_assignment_service import assign_work, update_work
from ..models import LaborAssignmentCreate, LaborAssignmentUpdate, LaborAssignment
from ..utils.jwt import verify_token

router = APIRouter(prefix="", tags=["Labor Assignments"])

@router.post("/labor-assignments", response_model=LaborAssignment, summary="Create labor assignment", description="Manager assigns work to a laborer for a product.")
async def create_assignment(data: LaborAssignmentCreate, username: str = Depends(verify_token), user=Depends(requires_role("MANAGER"))):
    try:
        doc = data.dict()
        res = await assign_work(doc)
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.put("/labor-assignments/{assignment_id}", response_model=LaborAssignment, summary="Update assignment", description="Worker updates progress for their assignment.")
async def update_assignment(assignment_id: str, update: LaborAssignmentUpdate, username: str = Depends(verify_token), user=Depends(requires_role("WORKER"))):
    try:
        res = await update_work(assignment_id, update.dict(exclude_none=True))
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
