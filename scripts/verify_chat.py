import httpx

client = httpx.Client(base_url="http://127.0.0.1:8000")

# 1. Status endpoint
status_res = client.get("/api/chat/status")
print("=== /api/chat/status ===")
print(status_res.json())

# 2. Test questions
questions = [
    "What is phishing?",
    "What does DMARC failure mean?",
    "Explain this email's risk score.",
    "How do I preserve forensic evidence?",
    "What is SHA-256?",
    "How do I analyze an email in TRACE-X?",
    "What is the capital of Japan?",
    "Explain this in simpler words.",
    "What is the difference between SPF and DKIM?",
    "Is this sender's location verified?"
]

print("\n=== Testing 10 Prompts Against Live Backend ===")
answers = []
for idx, q in enumerate(questions, 1):
    res = client.post("/api/chat", json={"message": q, "conversation_id": "live-test-session"})
    data = res.json()
    ans = data.get("answer", "")
    answers.append(ans)
    first_line = ans.split("\n")[0]
    print(f"{idx}. Q: {q}")
    print(f"   Mode: {data.get('mode')} | Intent: {data.get('intent')} | Topic: {data.get('topic')}")
    print(f"   Provider: {data.get('provider')}")
    print(f"   Response Start: {first_line[:90]}")
    print("-" * 70)

# Check uniqueness
unique_answers = set(answers)
print(f"\nTotal prompts: {len(questions)} | Unique responses: {len(unique_answers)}")
assert len(unique_answers) == len(questions), "All responses must be distinct!"
print("SUCCESS: All 10 questions produced distinct, tailored responses!")
