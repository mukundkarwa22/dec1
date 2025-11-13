from fastapi import APIRouter, HTTPException, Depends, Query
from ..utils.jwt import verify_token
from ..db import db
from datetime import datetime
from typing import Optional

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get("/orders", summary="Get order reports", description="Generate order reports within a date range")
async def get_order_reports(
    start_date: Optional[str] = Query(None, description="Start date in ISO format (YYYY-MM-DD)"),
    end_date: Optional[str] = Query(None, description="End date in ISO format (YYYY-MM-DD)"),
    username: str = Depends(verify_token)
):
    """
    Generate comprehensive order reports including:
    - Total orders count
    - Total revenue
    - Popular products
    - Status breakdown
    """
    try:
        # Build query filter
        query_filter = {}
        
        if start_date or end_date:
            date_filter = {}
            if start_date:
                # Parse start date and set to beginning of day
                start_dt = datetime.fromisoformat(start_date)
                date_filter["$gte"] = start_dt.isoformat()
            if end_date:
                # Parse end date and set to end of day
                end_dt = datetime.fromisoformat(end_date)
                end_dt = end_dt.replace(hour=23, minute=59, second=59)
                date_filter["$lte"] = end_dt.isoformat()
            query_filter["order_date"] = date_filter

        # Fetch all orders matching the filter
        orders = await db.orders.find(query_filter).to_list(length=None)
        
        if not orders:
            return {
                "total_orders": 0,
                "total_revenue": 0,
                "popular_products": [],
                "status_breakdown": {},
                "date_range": {
                    "start_date": start_date,
                    "end_date": end_date
                }
            }

        # Calculate total orders
        total_orders = len(orders)
        
        # Calculate total revenue (assuming price_per_piece exists in product data)
        # We'll need to fetch product details to calculate revenue
        total_revenue = 0
        product_stats = {}
        status_breakdown = {}
        
        for order in orders:
            # Count status breakdown
            status = order.get("status", "unknown")
            status_breakdown[status] = status_breakdown.get(status, 0) + 1
            
            # Track product statistics
            product_id = order.get("product_id")
            product_name = order.get("product_name", "Unknown Product")
            product_code = order.get("product_code", "N/A")
            quantity = order.get("quantity", 0)
            
            if product_id:
                if product_id not in product_stats:
                    product_stats[product_id] = {
                        "product_id": product_id,
                        "product_name": product_name,
                        "product_code": product_code,
                        "total_quantity": 0,
                        "order_count": 0
                    }
                product_stats[product_id]["total_quantity"] += quantity
                product_stats[product_id]["order_count"] += 1
        
        # Fetch product details for revenue calculation
        product_ids = list(product_stats.keys())
        products = await db.products.find({"id": {"$in": product_ids}}).to_list(length=None)
        
        # Create product price map
        product_prices = {}
        for product in products:
            product_prices[product["id"]] = product.get("per_piece_rate", 0)
        
        # Calculate revenue and enrich product stats
        for order in orders:
            product_id = order.get("product_id")
            quantity = order.get("quantity", 0)
            if product_id in product_prices:
                order_revenue = quantity * product_prices[product_id]
                total_revenue += order_revenue
                product_stats[product_id]["revenue"] = product_stats[product_id].get("revenue", 0) + order_revenue
                product_stats[product_id]["per_piece_rate"] = product_prices[product_id]
        
        # Sort products by quantity to find popular ones
        popular_products = sorted(
            product_stats.values(),
            key=lambda x: x["total_quantity"],
            reverse=True
        )[:10]  # Top 10 products
        
        return {
            "total_orders": total_orders,
            "total_revenue": round(total_revenue, 2),
            "popular_products": popular_products,
            "status_breakdown": status_breakdown,
            "date_range": {
                "start_date": start_date,
                "end_date": end_date
            },
            "average_order_value": round(total_revenue / total_orders, 2) if total_orders > 0 else 0
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")
