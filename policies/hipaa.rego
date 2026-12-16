package terraform.hipaa

import future.keywords.contains
import future.keywords.if
import future.keywords.in

# Helper: extract planned resources from Terraform JSON plan (or state/config fallback).
planned_resources := [rc |
	some rc in input.resource_changes
	rc.change.actions != ["delete"]
	rc.change.after != null
]

# GAP-01: S3 uploads bucket must use SSE-KMS with a customer-managed key (HIPAA 164.312(a)(2)(iv)).
deny contains msg if {
	some rc in planned_resources
	rc.type == "aws_s3_bucket_server_side_encryption_configuration"
	contains(rc.address, "uploads")
	rules := object.get(rc.change.after, "rule", [])
	not valid_s3_kms_rule(rules)
	msg := sprintf("GAP-01 violation on %s: S3 uploads bucket must enforce aws:kms with a customer-managed key.", [rc.address])
}

valid_s3_kms_rule(rules) if {
	some r in rules
	some apply in object.get(r, "apply_server_side_encryption_by_default", [])
	apply.sse_algorithm == "aws:kms"
	kms_key := object.get(apply, "kms_master_key_id", "")
	kms_key != null
	kms_key != ""
}

# GAP-02: DynamoDB submissions table must use SSE with a customer-managed KMS key (HIPAA 164.312(a)(2)(iv)).
deny contains msg if {
	some rc in planned_resources
	rc.type == "aws_dynamodb_table"
	sse_list := object.get(rc.change.after, "server_side_encryption", [])
	not valid_ddb_kms(sse_list)
	msg := sprintf("GAP-02 violation on %s: DynamoDB table must enable server_side_encryption with a kms_key_arn.", [rc.address])
}

valid_ddb_kms(sse_list) if {
	some s in sse_list
	s.enabled == true
	key_arn := object.get(s, "kms_key_arn", "")
	key_arn != null
	key_arn != ""
}

# GAP-03: S3 uploads bucket policy must deny non-TLS requests via aws:SecureTransport (HIPAA 164.312(e)(1)).
deny contains msg if {
	some rc in planned_resources
	rc.type == "aws_s3_bucket_policy"
	contains(rc.address, "uploads")
	policy_raw := object.get(rc.change.after, "policy", "")
	policy_raw != ""
	doc := json.unmarshal(policy_raw)
	not has_tls_deny(doc)
	msg := sprintf("GAP-03 violation on %s: S3 uploads bucket policy must explicitly deny non-TLS (aws:SecureTransport = false) traffic.", [rc.address])
}

has_tls_deny(doc) if {
	some stmt in object.get(doc, "Statement", [])
	stmt.Effect == "Deny"
	cond := object.get(stmt, "Condition", {})
	bool_cond := object.get(cond, "Bool", {})
	tls_val := object.get(bool_cond, "aws:SecureTransport", "")
	sprintf("%v", [tls_val]) == "false"
}

# GAP-04: S3 uploads bucket versioning must be Enabled (HIPAA 164.308(a)(7)).
deny contains msg if {
	some rc in planned_resources
	rc.type == "aws_s3_bucket_versioning"
	contains(rc.address, "uploads")
	ver_list := object.get(rc.change.after, "versioning_configuration", [])
	not has_enabled_versioning(ver_list)
	msg := sprintf("GAP-04 violation on %s: S3 uploads bucket versioning must be Enabled.", [rc.address])
}

has_enabled_versioning(ver_list) if {
	some v in ver_list
	v.status == "Enabled"
}

# GAP-07: Lambda inline policy must not grant overly broad wildcard actions or resources (HIPAA 164.312(a)(1)).
deny contains msg if {
	some rc in planned_resources
	rc.type == "aws_iam_role_policy"
	policy_raw := object.get(rc.change.after, "policy", "")
	policy_raw != ""
	doc := json.unmarshal(policy_raw)
	some stmt in object.get(doc, "Statement", [])
	stmt.Effect == "Allow"
	actions := normalize_list(object.get(stmt, "Action", []))
	resources := normalize_list(object.get(stmt, "Resource", []))
	has_broad_permission(actions, resources)
	msg := sprintf("GAP-07 violation on %s: IAM policy allows overly broad actions or wildcard resources.", [rc.address])
}

normalize_list(val) := [val] if {
	is_string(val)
} else := val if {
	is_array(val)
} else := []

has_broad_permission(actions, resources) if {
	some a in actions
	a == "*"
}

has_broad_permission(actions, resources) if {
	some a in actions
	endswith(a, ":*")
}

has_broad_permission(actions, resources) if {
	some r in resources
	r == "*"
}

# GAP-08: API Gateway stage must have access_log_settings configured (HIPAA 164.312(b)).
deny contains msg if {
	some rc in planned_resources
	rc.type == "aws_apigatewayv2_stage"
	logs := object.get(rc.change.after, "access_log_settings", [])
	not valid_apigw_logs(logs)
	msg := sprintf("GAP-08 violation on %s: API Gateway stage must configure access_log_settings.", [rc.address])
}

valid_apigw_logs(logs) if {
	some l in logs
	dest := object.get(l, "destination_arn", "")
	fmt := object.get(l, "format", "")
	dest != null
	dest != ""
	fmt != null
	fmt != ""
}
