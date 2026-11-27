import logging
from typing import Optional, Dict, Any, List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...db.session import get_db
from .gmail import get_current_user_id
from ...services.ai_chat_service import (
    process_chat_message,
    check_ai_provider_connectivity,
    SESSION_HISTORIES
)

logger = logging.getLogger("tracex.chat")

router = APIRouter(tags=["TRACE-X Assistant Chat"])

class ChatRequest(BaseModel):
    message: str = Field(..., description="User query or investigation question")
    conversation_id: Optional[str] = Field("default-session", description="Session or conversation identifier")
    context: Optional[Dict[str, Any]] = Field(None, description="Optional page context or active case telemetry")

class ClearChatRequest(BaseModel):
    conversation_id: Optional[str] = "default-session"

@router.get("/chat/status")
async def chat_status_endpoint(refresh: bool = Query(False, description="Force active probe check")):
    """
    Check real-time AI provider connectivity and operational mode.
    Returns:
    - status: 'connected' | 'unavailable' | 'unconfigured'
    - provider: Provider display name
    - model: Active LLM model
    - error: Sanitized error description if provider is failing
    """
    status_info = await check_ai_provider_connectivity(force_refresh=refresh)
    return status_info

@router.post("/chat")
async def chat_endpoint(
    payload: ChatRequest,
    db: Session = Depends(get_db),
    current_user_id: str = Depends(get_current_user_id)
):
    """
    TRACE-X Assistant Natural Language Chat Endpoint.
    Analyzes intent, evaluates cybersecurity context, queries modular AI LLM or domain expert engine,
    and returns authoritative forensic answers with interactive action suggestions.
    """
    if not payload.message or not payload.message.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Message cannot be empty."
        )

    try:
        result = await process_chat_message(
            message=payload.message.strip(),
            conversation_id=payload.conversation_id,
            context=payload.context,
            db=db,
            user_id=current_user_id
        )
        return result
    except Exception as err:
        logger.error(f"[TRACE-X Chat Error] Unhandled exception processing chat: {err}", exc_info=True)
        return {
            "answer": (
                "An unexpected processing exception occurred while analyzing your query. "
                "Please verify your question or consult the TRACE-X Investigations dashboard."
            ),
            "response": (
                "An unexpected processing exception occurred while analyzing your query. "
                "Please verify your question or consult the TRACE-X Investigations dashboard."
            ),
            "conversation_id": payload.conversation_id,
            "intent": "general_cybersecurity",
            "topic": "error_handling",
            "confidence": 0.0,
            "mode": "fallback_error",
            "provider": "TRACE-X Error Handler",
            "suggested_questions": ["How do I analyze an email in TRACE-X?", "Where can I find my cases?"],
            "actions": [{"label": "Open Dashboard", "action": "navigate_dashboard"}],
            "error": str(err)
        }

@router.get("/chat/history/{conversation_id}")
def get_chat_history(conversation_id: str):
    """Retrieve existing message history for an active session."""
    history = SESSION_HISTORIES.get(conversation_id, [])
    return {
        "conversation_id": conversation_id,
        "message_count": len(history),
        "history": history
    }

@router.post("/chat/clear")
def clear_chat_history(payload: ClearChatRequest):
    """Clear in-memory session history for a conversation ID."""
    conv_id = payload.conversation_id or "default-session"
    if conv_id in SESSION_HISTORIES:
        SESSION_HISTORIES[conv_id] = []
    return {"status": "cleared", "conversation_id": conv_id}
