import json
from pathlib import Path
from collections import Counter

audit_json = Path(__file__).resolve().parent.parent / "data" / "evidence_provenance_audit.json"
with open(audit_json, "r", encoding="utf-8") as f:
    records = json.load(f)

pasted = [x for x in records if x['registered_filename'] == 'pasted_rfc822_headers.txt']
print(f"Total pasted_rfc822_headers.txt: {len(pasted)}")

hashes = Counter()
samples = {}
for p in pasted:
    h = p['registered_sha256']
    hashes[h] += 1
    if h not in samples:
        samples[h] = {
            "size": p['disk_size'] or p['registered_size'],
            "sample": p['file_sample'][:150],
            "first_id": p['id'],
            "first_case": p['case_id'],
            "created": p['created_at'],
            "exists": p['exists_on_disk']
        }

for h, count in hashes.most_common():
    info = samples[h]
    print(f"\nHash: {h[:16]}... (Count: {count})")
    print(f"  Size: {info['size']} bytes | Exists: {info['exists']} | First ID: {info['first_id']} | Case: {info['first_case']} | Created: {info['created']}")
    print(f"  Content: {repr(info['sample'])}")
