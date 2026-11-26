import asyncio
import unittest
from unittest.mock import patch, AsyncMock
from app.services.ai_chat_service import (
    process_chat_message,
    classify_intent,
    normalize_text,
    check_ai_provider_connectivity,
    SESSION_HISTORIES
)

MOCK_CASE_1024 = {
    "caseId": "CASE-1024",
    "subject": "Urgent Account Verification Required",
    "from": "security@secure-login-example.com",
    "returnPath": "<bounces-srv992@bullet-vps-net.org>",
    "riskScore": 92,
    "verdict": "Critical Threat",
    "summary": "Credential phishing with DMARC failure and ZIP dropper.",
    "auth": {
        "dmarc": {
            "label": "DMARC: FAIL",
            "technicalDetails": "Header From does not align with Return-Path.",
            "recordFound": "v=DMARC1; p=reject"
        }
    },
    "signals": [
        {"title": "Sender Spoofing", "scoreImpact": 20, "explanation": "Return-Path routes to third-party VPS relay."},
        {"title": "DMARC Failure", "scoreImpact": 15, "explanation": "Domain alignment failed under strict reject policy."},
        {"title": "Malicious Dropper", "scoreImpact": 10, "explanation": "Invoice_2026.zip contains disguised script."}
    ],
    "primaryInfrastructure": {
        "ip": "185.220.101.42",
        "asnOrg": "Bulletproof Hosting B.V.",
        "city": "Amsterdam",
        "country": "Netherlands"
    }
}

class TestChatRelevance(unittest.TestCase):
    """
    Automated Relevance & Regression Test Suite for TRACE-X Assistant.
    Validates accurate, non-repetitive responses across all required prompt scenarios.
    """

    def setUp(self):
        SESSION_HISTORIES.clear()
        self.llm_patcher = patch("app.services.ai_chat_service.call_external_llm", new_callable=AsyncMock)
        self.mock_llm = self.llm_patcher.start()
        self.mock_llm.return_value = (None, None, "Unit test offline mode")

    def tearDown(self):
        self.llm_patcher.stop()

    # 1. Prompt: "What is phishing?"
    def test_prompt_what_is_phishing(self):
        res = asyncio.run(process_chat_message("What is phishing?", conversation_id="test-phish"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertIn("phishing", ans)
        self.assertTrue("impersonat" in ans or "deceptive" in ans or "attacker" in ans or "credential" in ans)
        # Must not repeat CASE-1024 specific findings when asked a general question
        self.assertNotIn("invoice_2026.zip", ans)
        self.assertEqual(res.get("intent"), "threat_detection")

    # 2. Prompt: "What does DMARC failure mean?"
    def test_prompt_dmarc_failure(self):
        res = asyncio.run(process_chat_message("What does DMARC failure mean?", conversation_id="test-dmarc"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertIn("dmarc", ans)
        self.assertTrue("align" in ans or "fail" in ans or "spoof" in ans)
        self.assertTrue("spf" in ans or "dkim" in ans or "rfc 7489" in ans)
        self.assertEqual(res.get("topic"), "dmarc_failure_explanation")

    # 3. Prompt: "Explain this email's risk score."
    def test_prompt_explain_risk_score_with_case(self):
        res = asyncio.run(process_chat_message(
            "Explain this email's risk score.",
            conversation_id="test-score-case",
            context={"case_data": MOCK_CASE_1024}
        ))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertIn("92", ans)
        self.assertIn("critical threat", ans)
        self.assertIn("case-1024", ans)
        self.assertIn("sender spoofing", ans)

    def test_prompt_explain_risk_score_without_case(self):
        res = asyncio.run(process_chat_message(
            "Explain this email's risk score.",
            conversation_id="test-score-nocase"
        ))
        ans = (res.get("answer") or res.get("response")).lower()
        # Should inform analyst that no active case is loaded
        self.assertTrue("no active" in ans or "scale" in ans or "analyze email" in ans)
        self.assertNotIn("case-1024", ans)

    # 4. Prompt: "How do I preserve forensic evidence?"
    def test_prompt_preserve_forensic_evidence(self):
        res = asyncio.run(process_chat_message("How do I preserve forensic evidence?", conversation_id="test-preserve"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertTrue("sha-256" in ans or "hash" in ans)
        self.assertTrue("chain of custody" in ans or "custody" in ans)
        self.assertTrue("raw" in ans or "eml" in ans or "vault" in ans)

    # 5. Prompt: "What is SHA-256?"
    def test_prompt_what_is_sha256(self):
        res = asyncio.run(process_chat_message("What is SHA-256?", conversation_id="test-sha"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertIn("sha-256", ans)
        self.assertTrue("hash" in ans or "fingerprint" in ans or "tamper" in ans or "cryptographic" in ans)
        self.assertNotIn("invoice_2026.zip", ans)

    # 6. Prompt: "How do I analyze an email in TRACE-X?"
    def test_prompt_how_to_analyze_email(self):
        res = asyncio.run(process_chat_message("How do I analyze an email in TRACE-X?", conversation_id="test-analyze"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertTrue("analyze tab" in ans or "analyze email" in ans or "upload" in ans or ".eml" in ans)
        self.assertEqual(res.get("topic"), "analyze_email_workflow")

    # 7. Prompt: "What is the capital of Japan?"
    def test_prompt_capital_of_japan(self):
        res = asyncio.run(process_chat_message("What is the capital of Japan?", conversation_id="test-japan"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertIn("tokyo", ans)
        # Must NEVER return email forensic findings for a geography query
        self.assertNotIn("dmarc", ans)
        self.assertNotIn("invoice_2026.zip", ans)
        self.assertNotIn("lookalike domain", ans)
        self.assertNotIn("sender impersonation", ans)

    # 8. Prompt: "Explain this in simpler words."
    def test_prompt_explain_simpler_words(self):
        # First turn: DMARC explanation
        asyncio.run(process_chat_message("What does DMARC failure mean?", conversation_id="test-simpler"))
        # Second turn: Follow up
        res = asyncio.run(process_chat_message("Explain this in simpler words.", conversation_id="test-simpler"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertTrue("simpler" in ans or "letter" in ans or "seal" in ans or "stamp" in ans or "postal" in ans)

    # 9. Prompt: "What is the difference between SPF and DKIM?"
    def test_prompt_difference_spf_dkim(self):
        res = asyncio.run(process_chat_message("What is the difference between SPF and DKIM?", conversation_id="test-spf-dkim"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertIn("spf", ans)
        self.assertIn("dkim", ans)
        self.assertTrue("ip" in ans or "server" in ans)
        self.assertTrue("signature" in ans or "cryptographic" in ans or "integrity" in ans)

    # 10. Prompt: "Is this sender's location verified?"
    def test_prompt_is_sender_location_verified(self):
        res = asyncio.run(process_chat_message("Is this sender's location verified?", conversation_id="test-location"))
        ans = (res.get("answer") or res.get("response")).lower()
        self.assertTrue("no" in ans or "never" in ans or "not" in ans)
        self.assertTrue("infrastructure" in ans or "vpn" in ans or "proxy" in ans or "routing" in ans)

    # 11. REGRESSION TEST: Ensure different questions NEVER return the same generic text
    def test_regression_no_repeated_generic_responses(self):
        prompts = [
            "What is phishing?",
            "What does DMARC failure mean?",
            "What is SHA-256?",
            "How do I analyze an email in TRACE-X?",
            "What is the capital of Japan?",
            "How do I preserve forensic evidence?",
            "Is this sender's location verified?"
        ]
        answers = []
        canned_old_response = (
            "i have reviewed all forensic telemetry for this case. the email exhibits critical anomalies: "
            "sender impersonation, dmarc alignment failure, a freshly registered lookalike domain"
        )

        for p in prompts:
            res = asyncio.run(process_chat_message(p, conversation_id=f"reg-{p[:10]}"))
            text = (res.get("answer") or res.get("response")).lower()
            # Ensure none match the broken canned response
            self.assertNotIn(canned_old_response, text)
            answers.append(text)

        # Ensure all answers are unique and distinct
        unique_answers = set(answers)
        self.assertEqual(len(unique_answers), len(prompts), "Every distinct prompt must yield a unique, tailored response!")

    # 12. Fallback mode label validation
    def test_fallback_mode_label_and_disclaimer(self):
        res = asyncio.run(process_chat_message("What is phishing?", conversation_id="test-label"))
        self.assertEqual(res.get("mode"), "rule_based_expert")
        self.assertIn("Local Cyber-Forensic Knowledge Base", res.get("provider"))
        self.assertTrue(bool(res.get("disclaimer")))
        self.assertFalse(res.get("provider") == "TRACE-X Local Client Fallback", "Backend should report its own local knowledge base, not client fallback")

    # 13. AI Provider mock test
    @patch("app.services.ai_chat_service.call_external_llm")
    def test_live_ai_provider_response(self, mock_llm):
        mock_llm.return_value = (
            "Phishing is an attack vector exploiting human trust through spoofed messages.",
            "Google Gemini (gemini-1.5-flash)",
            None
        )
        res = asyncio.run(process_chat_message("What is phishing?", conversation_id="test-mock-ai"))
        self.assertEqual(res.get("mode"), "ai_llm")
        self.assertEqual(res.get("provider"), "Google Gemini (gemini-1.5-flash)")
        self.assertIn("human trust", res.get("answer"))

    # 14. Provider failure handling
    @patch("app.services.ai_chat_service.call_external_llm")
    def test_provider_failure_graceful_fallback(self, mock_llm):
        mock_llm.return_value = (
            None,
            None,
            "OpenAI API returned HTTP 429: Rate limit exceeded"
        )
        res = asyncio.run(process_chat_message("What is phishing?", conversation_id="test-provider-fail"))
        # Should gracefully fall back to local expert mode and accurately report the failure
        self.assertEqual(res.get("mode"), "rule_based_expert")
        self.assertIn("Serving verified answer", res.get("disclaimer"))
        self.assertIn("Rate limit", res.get("disclaimer"))
        self.assertIn("phishing", (res.get("answer") or res.get("response")).lower())

if __name__ == "__main__":
    unittest.main()
