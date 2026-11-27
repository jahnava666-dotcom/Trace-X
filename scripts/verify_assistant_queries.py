import urllib.request
import json
import sys

def send_chat(msg, conv_id='audit-session'):
    req = urllib.request.Request(
        'http://127.0.0.1:8000/api/chat',
        data=json.dumps({'message': msg, 'conversation_id': conv_id}).encode('utf-8'),
        headers={'Content-Type': 'application/json'}
    )
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read().decode('utf-8'))

def main():
    print("=" * 60)
    print("TRACE-X ASSISTANT AUTOMATED ACCEPTANCE SUITE")
    print("=" * 60)

    # 1. Mandatory genuine emails
    res1 = send_chat('Give me only the genuine emails')
    assert 'CASE-2611-8458' in res1['answer'], f"Failed genuine emails: {res1['answer']}"
    assert res1.get('mode') == 'assistant_tool'
    print("[1] Mandatory Genuine Emails Scenario: PASS (Retrieved CASE-2611-8458)")

    # 2. Highest risk emails
    res2 = send_chat('Show my highest-risk emails')
    assert res2.get('tool_used') == 'get_highest_risk_emails'
    print("[2] Highest Risk Emails Scenario: PASS")

    # 3. Phishing emails
    res3 = send_chat('Show me phishing emails')
    assert res3.get('tool_used') == 'filter_gmail_messages'
    print("[3] Phishing Emails Filter: PASS")

    # 4. Review emails
    res4 = send_chat('Show me review emails')
    assert res4.get('tool_used') == 'filter_gmail_messages'
    print("[4] Review Emails Filter: PASS")

    # 5. DMARC failure filter
    res5 = send_chat('Which emails have failed DMARC?')
    assert res5.get('tool_used') == 'filter_emails_by_dmarc_failure'
    print("[5] DMARC Failures Email Query: PASS")

    # 6. Attachments
    res6 = send_chat('Find emails with attachments')
    assert res6.get('tool_used') == 'filter_emails_by_attachments'
    print("[6] Emails with Attachments Query: PASS")

    # 7. Spam count
    res7 = send_chat('How many emails are in Gmail spam?')
    assert res7.get('tool_used') == 'filter_emails_by_native_location'
    print("[7] Native Gmail Spam Count Query: PASS")

    # 8. Trash count
    res8 = send_chat('Show me emails in Trash')
    assert res8.get('tool_used') == 'filter_emails_by_native_location'
    print("[8] Native Gmail Trash Count Query: PASS")

    # 9. Educational DMARC Explanation
    res9 = send_chat('What does DMARC failure mean?')
    ans9 = res9['answer'].lower()
    assert 'dmarc' in ans9
    assert ('spf' in ans9 or 'dkim' in ans9 or 'align' in ans9)
    print("[9] Educational DMARC Explanation: PASS (Educational concept returned)")

    # 10. Latest investigation
    res10 = send_chat('Summarize the latest investigation')
    assert res10.get('tool_used') == 'get_latest_investigation'
    print("[10] Latest Investigation Summary: PASS")

    print("=" * 60)
    print("ALL 10 TRACE-X ASSISTANT SCENARIOS PASSED WITH ZERO ERRORS!")
    print("=" * 60)

if __name__ == '__main__':
    main()

