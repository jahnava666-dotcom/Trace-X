import unittest
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient
from app.main import app

class TestChatEndpoints(unittest.TestCase):
    """
    API endpoint integration tests for TRACE-X Chatbot.
    Tests /api/chat, /api/chat/status, /api/chat/clear, and /api/chat/history.
    """

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def setUp(self):
        self.llm_patcher = patch("app.services.ai_chat_service.call_external_llm", new_callable=AsyncMock)
        self.mock_llm = self.llm_patcher.start()
        self.mock_llm.return_value = (None, None, "Unit test offline mode")

    def tearDown(self):
        self.llm_patcher.stop()

    def test_get_chat_status(self):
        res = self.client.get("/api/chat/status")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("status", data)
        self.assertIn(data["status"], ["connected", "unavailable", "unconfigured", "offline"])

    def test_post_chat_valid_message(self):
        res = self.client.post("/api/chat", json={
            "message": "What does DMARC failure mean?",
            "conversation_id": "test-api-session"
        })
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("answer", data)
        self.assertIn("response", data)
        self.assertIn("mode", data)
        self.assertIn("provider", data)
        self.assertIn("dmarc", data["answer"].lower())

    def test_post_chat_empty_message_400(self):
        res = self.client.post("/api/chat", json={
            "message": "   ",
            "conversation_id": "test-empty"
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("Message cannot be empty", res.json().get("detail", ""))

    def test_chat_history_and_clear(self):
        conv_id = "test-history-flow"
        # Send a message
        self.client.post("/api/chat", json={
            "message": "What is SHA-256?",
            "conversation_id": conv_id
        })

        # Retrieve history
        h_res = self.client.get(f"/api/chat/history/{conv_id}")
        self.assertEqual(h_res.status_code, 200)
        h_data = h_res.json()
        self.assertEqual(h_data["conversation_id"], conv_id)
        self.assertGreaterEqual(h_data["message_count"], 2)

        # Clear history
        c_res = self.client.post("/api/chat/clear", json={"conversation_id": conv_id})
        self.assertEqual(c_res.status_code, 200)
        self.assertEqual(c_res.json()["status"], "cleared")

        # Verify cleared
        h_res2 = self.client.get(f"/api/chat/history/{conv_id}")
        self.assertEqual(h_res2.json()["message_count"], 0)

    def test_legacy_ai_assistant_endpoint(self):
        res = self.client.post("/api/ai-assistant", json={
            "query": "What is phishing?"
        })
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("response", data)
        self.assertIn("phishing", data["response"].lower())

if __name__ == "__main__":
    unittest.main()
