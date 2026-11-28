import json
from pathlib import Path

audit_json = Path(__file__).resolve().parent.parent / "data" / "evidence_provenance_audit.json"
with open(audit_json, "r", encoding="utf-8") as f:
    records = json.load(f)

print("=" * 80)
print("INSPECTING CASE-1024 RECORDS")
print("=" * 80)
c1024 = [x for x in records if x['case_id'] == 'CASE-1024']
for x in c1024:
    print(f"ID: {x['id']}")
    print(f"  File: {x['registered_filename']} | Type: {x['declared_type']} | MIME: {x['declared_mime']}")
    print(f"  Exists: {x['exists_on_disk']} | Size: {x['disk_size']} bytes (Reg: {x['registered_size']})")
    print(f"  Created: {x['created_at']} | Actor: {x['user_id']}")
    print(f"  Description: {x['description']}")
    print(f"  Sample: {repr(x['file_sample'][:120])}")
    print(f"  Audit Actions: {[a['action'] + ' (#' + str(a['seq']) + ')' for a in x['audit_events']]}")
    print("-" * 60)
