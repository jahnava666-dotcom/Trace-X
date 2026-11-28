import json
from pathlib import Path
from collections import Counter, defaultdict

audit_json = Path(__file__).resolve().parent.parent / "data" / "evidence_provenance_audit.json"
with open(audit_json, "r", encoding="utf-8") as f:
    records = json.load(f)

print(f"Total Records: {len(records)}")

cases = Counter()
declared_types = Counter()
actual_extensions = Counter()
missing_files = []
small_files = []
csv_mismatches = []
gmail_sync_records = []
test_records = []

for r in records:
    cases[r['case_id']] += 1
    declared_types[r['declared_type']] += 1
    fn = r['registered_filename'] or ""
    ext = Path(fn).suffix.lower() if fn else "none"
    actual_extensions[ext] += 1

    if not r['exists_on_disk']:
        missing_files.append(r)
    elif r['disk_size'] < 1000:
        small_files.append(r)

    # Check for CSV mismatch where CSV is labeled RFC-822 EML
    if ext == ".csv" or "csv" in fn.lower() or "csv" in r['declared_mime'].lower():
        csv_mismatches.append(r)

    # Check for Gmail sync
    if "gmail_" in fn and r['declared_type'] == "Gmail Inbound EML":
        gmail_sync_records.append(r)

print("\n--- DECLARED TYPES ---")
for dt, cnt in declared_types.most_common():
    print(f"  {dt}: {cnt}")

print("\n--- FILE EXTENSIONS ---")
for ext, cnt in actual_extensions.most_common():
    print(f"  {ext}: {cnt}")

print(f"\nMissing Files Count: {len(missing_files)}")
print(f"Small Files (< 1000 bytes) Count: {len(small_files)}")
print(f"CSV Related Records Count: {len(csv_mismatches)}")
print(f"Gmail Sync Records Count: {len(gmail_sync_records)}")

print("\n--- CSV RECORDS DETAIL ---")
for c in csv_mismatches:
    print(f"  ID: {c['id']} | Case: {c['case_id']} | Filename: {c['registered_filename']} | Declared: {c['declared_type']} | MIME: {c['declared_mime']} | Size: {c['disk_size']}")
    print(f"  Sample: {repr(c['file_sample'][:100])}")

print("\n--- MISSING FILES DETAIL ---")
for m in missing_files:
    print(f"  ID: {m['id']} | Case: {m['case_id']} | Filename: {m['registered_filename']} | Path: {m['storage_path']}")

print("\n--- TOP CASES BY EVIDENCE COUNT ---")
for case_id, cnt in cases.most_common(20):
    print(f"  {case_id}: {cnt} items")
