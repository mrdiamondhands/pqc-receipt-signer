"""Validate bundled sidecars against the v1.1 JSON Schema (requires jsonschema)."""
import json
import sys
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parent.parent
schema = json.loads((ROOT / "schemas" / "receipt-signature-sidecar-v1.1.schema.json").read_text())
jsonschema.Draft202012Validator.check_schema(schema)
validator = jsonschema.Draft202012Validator(schema)
index = json.loads((ROOT / "vectors" / "index.json").read_text())
failures = 0
seen = set()
for case in index["cases"]:
    name = case["sidecar"]
    if name in seen:
        continue
    seen.add(name)
    errors = list(validator.iter_errors(json.loads((ROOT / "vectors" / name).read_text())))
    structural_fail = case["name"] in ("unknown-field", "missing-scope-notice")
    if case["expect"] == "PASS" or not structural_fail:
        status = "valid" if not errors else "INVALID"
        if errors:
            failures += 1
    else:
        status = "invalid-as-expected" if errors else "UNEXPECTEDLY VALID"
        if not errors:
            failures += 1
    print(f"{name}: schema {status}")
print("schema validation", "PASS" if failures == 0 else "FAIL")
sys.exit(0 if failures == 0 else 1)
