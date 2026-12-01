from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from ...db.session import get_db
from ...models.notification import InAppNotificationModel
from ...services.in_app_notification_service import InAppNotificationService
from .gmail import get_current_user_id

router = APIRouter(prefix="/notifications", tags=["In-App Notifications"])


@router.get("")
@router.get("/")
def list_in_app_notifications(
    filter: str = Query("all", description="Filter notifications: 'all' | 'unread' | 'read' | 'critical'"),
    category: Optional[str] = Query(None, description="Optional category filter"),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    """
    Retrieve persistent, user-scoped in-app notifications with read/unread/critical filtering and live counts.
    """
    base_q = db.query(InAppNotificationModel).filter(
        InAppNotificationModel.user_id == current_user_id
    )

    clean_filter = (filter or "all").strip().lower()
    if clean_filter == "unread":
        base_q = base_q.filter(InAppNotificationModel.is_read == False)
    elif clean_filter == "read":
        base_q = base_q.filter(InAppNotificationModel.is_read == True)
    elif clean_filter == "critical":
        base_q = base_q.filter(InAppNotificationModel.is_critical == True)

    if category:
        base_q = base_q.filter(InAppNotificationModel.category == category.strip())

    items = (
        base_q.order_by(InAppNotificationModel.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    counts = InAppNotificationService.get_counts(db, current_user_id)
    return {
        "notifications": [item.to_dict() for item in items],
        "counts": counts,
    }


@router.get("/unread-count")
def get_unread_notification_count(
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    """Lightweight endpoint returning unread & total counts for the authenticated user."""
    counts = InAppNotificationService.get_counts(db, current_user_id)
    return counts


@router.post("/mark-all-read")
def mark_all_notifications_read(
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    """Mark all unread notifications belonging to the authenticated user as read."""
    now = datetime.utcnow()
    updated = (
        db.query(InAppNotificationModel)
        .filter(
            InAppNotificationModel.user_id == current_user_id,
            InAppNotificationModel.is_read == False,
        )
        .update({"is_read": True, "read_at": now}, synchronize_session=False)
    )
    db.commit()
    return {
        "success": True,
        "updatedCount": updated,
        "counts": InAppNotificationService.get_counts(db, current_user_id),
    }


@router.delete("/clear-read")
def clear_read_notifications(
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    """Delete all read notifications belonging to the authenticated user."""
    deleted = (
        db.query(InAppNotificationModel)
        .filter(
            InAppNotificationModel.user_id == current_user_id,
            InAppNotificationModel.is_read == True,
        )
        .delete(synchronize_session=False)
    )
    db.commit()
    return {
        "success": True,
        "deletedCount": deleted,
        "counts": InAppNotificationService.get_counts(db, current_user_id),
    }


@router.patch("/{notification_id}/read")
@router.post("/{notification_id}/read")
def mark_notification_read(
    notification_id: str,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    """Mark a single notification as read (enforcing strict user ownership)."""
    item = (
        db.query(InAppNotificationModel)
        .filter(InAppNotificationModel.id == notification_id)
        .first()
    )
    if not item:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found.",
        )
    if item.user_id != current_user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Notification belongs to another user.",
        )

    if not item.is_read:
        item.is_read = True
        item.read_at = datetime.utcnow()
        db.commit()
        db.refresh(item)

    return {
        "success": True,
        "notification": item.to_dict(),
        "counts": InAppNotificationService.get_counts(db, current_user_id),
    }


@router.delete("/{notification_id}")
def delete_notification(
    notification_id: str,
    current_user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    """Delete a single notification belonging to the authenticated user."""
    item = (
        db.query(InAppNotificationModel)
        .filter(InAppNotificationModel.id == notification_id)
        .first()
    )
    if not item:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found.",
        )
    if item.user_id != current_user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Notification belongs to another user.",
        )

    db.delete(item)
    db.commit()
    return {
        "success": True,
        "counts": InAppNotificationService.get_counts(db, current_user_id),
    }
