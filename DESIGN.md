# GRC Engineering Capstone — Design Rationale & Trade-Offs

## 1. Scope & Regional Architecture
* **Primary Framework:** HIPAA Security Rule (`45 CFR Part 164 Subpart C`), with cross-reference awareness in gap analysis (`SOC 2` / `CMMC`) while keeping implementation focused and auditable.
* **Active Region & DR Roadmap:** The intake workload (`API Gateway`, `Lambda`, `DynamoDB`, `S3`) and foundational audit/KMS controls run in `us-east-1` to keep test execution fast and deterministic, with a multi-region DR roadmap for failover and cross-region recovery rather than premature active-active complexity.

## 2. Key Governance & Security Design Decisions
* **Object Lock in `GOVERNANCE` Mode:** Chosen over `COMPLIANCE` mode so immutable retention prevents accidental or unauthorized deletion during normal operations while preserving an auditable break-glass/governance override path for authorized security/risk administrators.
* **Separate Evidence-Vault Account:** Writing signed evidence bundles (`manifest.json`, `checksums.sha256`, `manifest.sigstore.json`) to a dedicated evidence-vault account establishes strong separation of duties so workload operators cannot tamper with or erase audit history.
* **Post-Merge / Pre-Apply Manual Approval Gate:** Automated policy checks (`opa test` + `conftest test`) run on pull requests and plan generation to fail closed early, while a manual environment approval gate (`production-approval`) after merge and before `terraform apply` enforces human-in-the-loop accountability on production state mutations.

## 3. Practical Gap Remediation Strategy
* **Remediated in Terraform + Enforced in Rego:**
  * `GAP-01` (S3 uploads SSE-KMS with customer CMK)
  * `GAP-02` (DynamoDB submissions table CMK encryption)
  * `GAP-03` (S3 uploads bucket policy denying `aws:SecureTransport = false`)
  * `GAP-04` (S3 uploads bucket versioning `Enabled`)
  * `GAP-07` (Scoped Lambda IAM permissions removing broad wildcards)
  * `GAP-08` (API Gateway `$default` stage access logging)
* **Explicitly Scoped / Risk-Accepted or Roadmap Items:**
  * `GAP-05` (Lambda VPC attachment) and `GAP-06` (reserved concurrency, DLQ, X-Ray) are documented transparently in OSCAL and risk notes rather than over-engineering non-core plumbing at the expense of working controls and evidence integrity.
