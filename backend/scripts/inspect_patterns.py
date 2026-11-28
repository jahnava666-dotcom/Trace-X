import json
from pathlib import Path
from collections import Counter

audit_json = Path(__file__).resolve().parent.parent / "data" / "evidence_provenance_audit.json"
with open(audit_json, "r", encoding="utf-8") as f:
    records = json.load(f)

non_1024 = [x for x in records if x['case_id'] != 'CASE-1024']
print(f"Non-1024 Records Count: {len(non_1024)}")

# Group by patterns in filename and case_id
patterns = Counter()
case_demo_status = Counter()

for x in non_1024:
    fn = x['registered_filename'] or ""
    cid = x['case_id']
    is_demo = x['case_is_demo']
    case_demo_status[is_demo] += 1
    
    if fn.startswith("gmail_1a21"):
        patterns["real_gmail_sync_oauth"] += 1
    elif fn.startswith("gmail_msg_") or "unique-123" in fn:
        patterns["synthetic_gmail_test_mock"] += 1
    elif fn == "pasted_rfc822_headers.txt":
        patterns["pasted_rfc822_headers"] += 1
    elif fn == "urgent_alert.eml":
        patterns["synthetic_urgent_alert_eml"] += 1
    elif fn == "outlook_sample.msg":
        patterns["outlook_sample_msg"] += 1
    elif fn == "traversal.eml":
        patterns["synthetic_traversal_eml"] += 1
    elif "CASE-1024_Forensic_Report" in fn:
        patterns["exported_report_txt"] += 1
    else:
        patterns[f"other_{fn}"] += 1

print("\n--- PATTERN BREAKDOWN ---")
for p, c in patterns.most_common():
    print(f"  {p}: {c}")

print("\n--- CASE DEMO STATUS (CaseModel.is_simulated_demo) ---")
for s, c in case_demo_status.most_common():
    print(f"  is_simulated_demo={s}: {c}")

# Let's inspect the real_gmail_sync_oauth records
real_gmails = [x for x in non_1024 if (x['registered_filename'] or "").startswith("gmail_1a21")]
print(f"\nReal Gmail OAuth Sync Records Count: {len(real_gmails)}")
for g in real_gmails[:10]:
    print(f"  ID: {g['id']} | Case: {g['case_id']} | Subject: {g['case_subject']} | Size: {g['disk_size']} bytes | Sample: {repr(g['file_sample'][:70])}")

# Let's inspect "other" records
other_records = [x for x in non_1024 if not (x['registered_filename'] or "").startswith("gmail_1a21") and not any(k in (x['registered_filename'] or "") for k in ["pasted", "urgent", "outlook", "traversal", "gmail_msg", "unique-123", "CASE-1024"])]
print(f"\nOther Uncategorized Records ({len(other_records)}):")
for o in other_records:
    print(f"  ID: {o['id']} | Case: {o['case_id']} | File: {o['registered_filename']} | Size: {o['disk_size']} | Sample: {repr(o['file_sample'][:70])}")
