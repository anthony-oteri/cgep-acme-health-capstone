output "phi_kms_key_arn" {
  value       = aws_kms_key.phi.arn
  description = "Customer-managed KMS key ARN for PHI data at rest."
}

output "audit_kms_key_arn" {
  value       = aws_kms_key.audit.arn
  description = "Customer-managed KMS key ARN for compliance evidence and audit logs."
}

output "evidence_vault_bucket" {
  value       = aws_s3_bucket.evidence_vault.id
  description = "Object-locked S3 evidence vault bucket."
}

output "cloudtrail_name" {
  value       = aws_cloudtrail.audit.name
  description = "CloudTrail audit trail name."
}
