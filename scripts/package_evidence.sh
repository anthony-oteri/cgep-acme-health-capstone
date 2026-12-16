#!/usr/bin/env bash
set -euo pipefail

BUNDLE_DIR="${1:-evidence/latest}"
VAULT_BUCKET="${EVIDENCE_VAULT_BUCKET:-}"
AWS_REGION="${AWS_REGION:-us-east-1}"

rm -rf "$BUNDLE_DIR"
mkdir -p "$BUNDLE_DIR"

cp policies/tfplan.json "$BUNDLE_DIR/tfplan.json"
cp -r policies "$BUNDLE_DIR/policies"

opa test policies/ -v > "$BUNDLE_DIR/opa-test.txt"
conftest test policies/tfplan.json --policy policies/hipaa.rego --namespace terraform.hipaa --output json > "$BUNDLE_DIR/conftest-report.json" || true

python3 - "$BUNDLE_DIR" "$AWS_REGION" <<'PY'
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

bundle_dir = sys.argv[1]
region = sys.argv[2]
entries = []

for root, _, files in os.walk(bundle_dir):
    for name in sorted(files):
        if name in {
            "manifest.json",
            "checksums.sha256",
            "manifest.sig",
            "manifest.pem",
            "ephemeral.key",
            "ephemeral.pub",
        }:
            continue
        full_path = os.path.join(root, name)
        rel_path = os.path.relpath(full_path, bundle_dir).replace("\\", "/")
        h = hashlib.sha256()
        with open(full_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        entries.append({"file": rel_path, "sha256": h.hexdigest()})

manifest = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "framework": "HIPAA Security Rule (45 CFR Part 164 Subpart C)",
    "region": region,
    "retention_mode": "GOVERNANCE",
    "artifacts": entries,
}

with open(os.path.join(bundle_dir, "manifest.json"), "w", encoding="utf-8", newline="\n") as mf:
    json.dump(manifest, mf, indent=2)
    mf.write("\n")

with open(os.path.join(bundle_dir, "checksums.sha256"), "w", encoding="utf-8", newline="\n") as cf:
    for item in entries:
        cf.write(f"{item['sha256']}  {item['file']}\n")
PY

(cd "$BUNDLE_DIR" && sha256sum -c checksums.sha256)

if [ "${GITHUB_ACTIONS:-}" = "true" ] && [ "${USE_SIGSTORE_OIDC:-true}" = "true" ]; then
  COSIGN_EXPERIMENTAL=1 cosign sign-blob \
    --yes \
    --output-signature "$BUNDLE_DIR/manifest.sig" \
    --output-certificate "$BUNDLE_DIR/manifest.pem" \
    "$BUNDLE_DIR/manifest.json"
  COSIGN_EXPERIMENTAL=1 cosign verify-blob \
    --certificate "$BUNDLE_DIR/manifest.pem" \
    --signature "$BUNDLE_DIR/manifest.sig" \
    "$BUNDLE_DIR/manifest.json"
else
  rm -f cosign.key cosign.pub
  COSIGN_PASSWORD="${COSIGN_PASSWORD:-capstone-local-test}" cosign generate-key-pair >/dev/null 2>&1
  if [ -f cosign.key ] && [ -f cosign.pub ]; then
    mv cosign.key "$BUNDLE_DIR/ephemeral.key"
    mv cosign.pub "$BUNDLE_DIR/ephemeral.pub"
    COSIGN_PASSWORD="${COSIGN_PASSWORD:-capstone-local-test}" cosign sign-blob \
      --key "$BUNDLE_DIR/ephemeral.key" \
      --bundle "$BUNDLE_DIR/manifest.sigstore.json" \
      "$BUNDLE_DIR/manifest.json"
    cosign verify-blob \
      --key "$BUNDLE_DIR/ephemeral.pub" \
      --bundle "$BUNDLE_DIR/manifest.sigstore.json" \
      "$BUNDLE_DIR/manifest.json"
  fi
fi

if [ -n "$VAULT_BUCKET" ]; then
  STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
  RETAIN_UNTIL="$(python3 -c 'from datetime import datetime, timedelta, timezone; print((datetime.now(timezone.utc)+timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
  for f in manifest.json checksums.sha256 manifest.sig; do
    if [ -f "$BUNDLE_DIR/$f" ]; then
      aws s3api put-object \
        --region "$AWS_REGION" \
        --bucket "$VAULT_BUCKET" \
        --key "evidence/${STAMP}/$f" \
        --body "$BUNDLE_DIR/$f" \
        --object-lock-mode GOVERNANCE \
        --object-lock-retain-until-date "$RETAIN_UNTIL"
    fi
  done
fi
