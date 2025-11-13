
from ..repositories.labor_assignment_repo import create_assignment, get_assignment, update_assignment
from ..repositories.product_repo import get_product_by_id
from datetime import datetime, timezone

async def assign_work(data):
    # minimal validation and business rules
    product = await get_product_by_id(data["product_id"])
    if not product:
        raise Exception("Product not found")
    assignment = data.copy()
    assignment.setdefault("id", str(__import__("uuid").uuid4()))
    assignment.setdefault("pieces_completed", 0)
    assignment.setdefault("payment_due", 0.0)
    assignment.setdefault("payment_made", 0.0)
    assignment.setdefault("status", "ASSIGNED")
    assignment.setdefault("assigned_date", datetime.now(timezone.utc).isoformat())
    await create_assignment(assignment)
    return assignment

async def update_work(assignment_id, update_data):
    assignment = await get_assignment(assignment_id)
    if not assignment:
        raise Exception("Assignment not found")
    # compute payment if pieces_completed present
    if "pieces_completed" in update_data:
        prod = await get_product_by_id(assignment["product_id"])
        if prod:
            update_data["payment_due"] = update_data["pieces_completed"] * prod.get("per_piece_rate", 0)
    await update_assignment(assignment_id, update_data)
    return await get_assignment(assignment_id)
