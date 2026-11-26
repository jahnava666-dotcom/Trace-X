from typing import Optional, Dict, Any
from fastapi import APIRouter
from pydantic import BaseModel
from ...services.ai_chat_service import process_chat_message

router = APIRouter(tags=["AI Forensic Assistant"])

class AiQueryRequest(BaseModel):
    query: str
    caseData: Optional[Dict[str, Any]] = None

@router.post("/ai-assistant")
async def ai_assistant_query(payload: AiQueryRequest):
    """
    Forensic AI Analyst triage assistant endpoint (maintained for backward compatibility).
    Routes queries through the unified TRACE-X intelligence pipeline.
    """
    context = {}
    if payload.caseData:
        context = {
            "current_page": "results",
            "case_id": payload.caseData.get("caseId"),
            "case_data": payload.caseData
        }

    conv_id = f"legacy-{payload.caseData.get('caseId', 'session')}" if payload.caseData else "legacy-session"
    result = await process_chat_message(
        message=payload.query,
        conversation_id=conv_id,
        context=context if context else None
    )

    return {
        "response": result.get("response") or result.get("answer"),
        "answer": result.get("answer") or result.get("response"),
        "mode": result.get("mode"),
        "provider": result.get("provider"),
        "intent": result.get("intent"),
        "topic": result.get("topic")
    }
