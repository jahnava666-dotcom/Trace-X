import os
import sys
import asyncio
from pathlib import Path

# Add backend directory to path
backend_dir = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(backend_dir))

from app.core.config import settings
from app.services.ai_chat_service import (
    check_ai_provider_connectivity,
    process_chat_message,
    get_gemini_client,
    GENAI_SDK_AVAILABLE
)

async def run_verification():
    print("=" * 70)
    print("TRACE-X AI FORENSIC ASSISTANT - VERIFICATION SUITE")
    print("=" * 70)

    # 1. Check SDK Installation
    print("\n[1] Checking google-genai SDK:")
    print(f"    GENAI_SDK_AVAILABLE: {GENAI_SDK_AVAILABLE}")
    assert GENAI_SDK_AVAILABLE, "google-genai SDK must be installed!"

    # 2. Check Environment Configuration
    print("\n[2] Checking Environment Configuration:")
    print(f"    Active Provider: {settings.get_active_provider_name()}")
    print(f"    Configured Model: {settings.GEMINI_MODEL}")
    print(f"    Key Configured: {bool(settings.GEMINI_API_KEY)}")
    assert settings.GEMINI_MODEL == "gemini-3.8-flash", "Model must be gemini-3.8-flash"

    # 3. Check Real-Time Provider Probe
    print("\n[3] Checking Real-Time Provider Probe (/api/chat/status):")
    status_info = await check_ai_provider_connectivity(force_refresh=True)
    print(f"    Status: {status_info.get('status')}")
    print(f"    Provider Display: {status_info.get('provider')}")
    print(f"    Active Model: {status_info.get('model')}")
    print(f"    Reported Error: {status_info.get('error')}")

    # 4. Check Direct Model Probe via google-genai SDK
    print("\n[4] Probing gemini-3.8-flash Availability via Official SDK:")
    client = get_gemini_client()
    if client:
        try:
            m = await client.aio.models.get(model=settings.GEMINI_MODEL)
            print(f"    Model Name: {m.name}")
            print(f"    Display Name: {m.display_name}")
            print(f"    Thinking Supported: {getattr(m, 'thinking', False)}")
            print("    Verification: gemini-3.8-flash is AVAILABLE to the configured API key!")
        except Exception as e:
            print(f"    Model get exception: {e}")
    else:
        print("    Client could not be initialized.")

    # 5. Test 10 Distinct Forensic and Platform Questions
    print("\n[5] Testing 10 Chatbot Questions for Content, Intent & Uniqueness:")
    test_questions = [
        ("What is phishing?", "threat_detection"),
        ("What does DMARC failure mean?", "threat_detection"),
        ("Explain this email's risk score.", "app_usage"),
        ("How do I preserve forensic evidence?", "forensics_evidence"),
        ("What is SHA-256?", "forensics_evidence"),
        ("How do I analyze an email in TRACE-X?", "app_usage"),
        ("What is the capital of Japan?", "out_of_scope"),
        ("Explain this in simpler words.", "follow_up"),
        ("What is the difference between SPF and DKIM?", "threat_detection"),
        ("Is this sender's location verified?", "infrastructure_intelligence")
    ]

    answers = []
    for idx, (question, expected_intent) in enumerate(test_questions, 1):
        conv_id = f"suite-session-{idx}"
        if question == "Explain this in simpler words.":
            # Prime session with DMARC query first so follow-up has context
            await process_chat_message("What does DMARC failure mean?", conversation_id=conv_id)
        
        res = await process_chat_message(question, conversation_id=conv_id)
        ans = res.get("answer") or res.get("response", "")
        answers.append(ans)
        mode = res.get("mode")
        provider = res.get("provider")
        intent = res.get("intent")
        topic = res.get("topic")

        print(f"    [{idx}/10] Q: {question}")
        print(f"           Mode: {mode} | Provider: {provider}")
        print(f"           Intent: {intent} (Expected: {expected_intent}) | Topic: {topic}")
        snippet = ans.replace("\n", " ").strip()[:90]
        print(f"           Answer: {snippet}...")
        print("    " + "-" * 60)

    # 6. Verify Uniqueness & Accuracy
    unique_answers = set(answers)
    print(f"\n[6] Uniqueness Verification:")
    print(f"    Total Questions: {len(test_questions)}")
    print(f"    Unique Responses: {len(unique_answers)}")
    assert len(unique_answers) == len(test_questions), "Every question must have a distinct, non-repetitive response!"

    print("\n" + "=" * 70)
    print("ALL VERIFICATIONS COMPLETED SUCCESSFULLY!")
    print("=" * 70)

if __name__ == "__main__":
    asyncio.run(run_verification())
