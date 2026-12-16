package terraform.hipaa

test_compliant_plan_passes if {
	plan := {"resource_changes": [
		{
			"address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
			"type": "aws_s3_bucket_server_side_encryption_configuration",
			"change": {
				"actions": ["no-op"],
				"after": {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": "arn:aws:kms:us-east-1:123456789012:key/test"}]}]},
			},
		},
		{
			"address": "aws_dynamodb_table.intake",
			"type": "aws_dynamodb_table",
			"change": {
				"actions": ["no-op"],
				"after": {"server_side_encryption": [{"enabled": true, "kms_key_arn": "arn:aws:kms:us-east-1:123456789012:key/test"}]},
			},
		},
		{
			"address": "aws_s3_bucket_policy.uploads",
			"type": "aws_s3_bucket_policy",
			"change": {
				"actions": ["no-op"],
				"after": {"policy": json.marshal({"Statement": [{"Effect": "Deny", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})},
			},
		},
		{
			"address": "aws_s3_bucket_versioning.uploads",
			"type": "aws_s3_bucket_versioning",
			"change": {
				"actions": ["no-op"],
				"after": {"versioning_configuration": [{"status": "Enabled"}]},
			},
		},
		{
			"address": "aws_iam_role_policy.lambda_inline",
			"type": "aws_iam_role_policy",
			"change": {
				"actions": ["no-op"],
				"after": {"policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": "arn:aws:dynamodb:us-east-1:123456789012:table/intake"}]})},
			},
		},
		{
			"address": "aws_apigatewayv2_stage.default",
			"type": "aws_apigatewayv2_stage",
			"change": {
				"actions": ["no-op"],
				"after": {"access_log_settings": [{"destination_arn": "arn:aws:logs:us-east-1:123456789012:log-group:/aws/apigw/test", "format": "{\"requestId\":\"$context.requestId\"}"}]},
			},
		},
	]}
	count(deny) == 0 with input as plan
}

test_s3_missing_kms_key_fails_closed if {
	plan := {"resource_changes": [{
		"address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
		"type": "aws_s3_bucket_server_side_encryption_configuration",
		"change": {
			"actions": ["update"],
			"after": {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256", "kms_master_key_id": ""}]}]},
		},
	}]}
	count(deny) > 0 with input as plan
}

test_ddb_missing_cmk_fails_closed if {
	plan := {"resource_changes": [{
		"address": "aws_dynamodb_table.intake",
		"type": "aws_dynamodb_table",
		"change": {
			"actions": ["update"],
			"after": {"server_side_encryption": [{"enabled": false, "kms_key_arn": ""}]},
		},
	}]}
	count(deny) > 0 with input as plan
}

test_s3_missing_tls_deny_fails_closed if {
	plan := {"resource_changes": [{
		"address": "aws_s3_bucket_policy.uploads",
		"type": "aws_s3_bucket_policy",
		"change": {
			"actions": ["update"],
			"after": {"policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})},
		},
	}]}
	count(deny) > 0 with input as plan
}

test_s3_versioning_disabled_fails_closed if {
	plan := {"resource_changes": [{
		"address": "aws_s3_bucket_versioning.uploads",
		"type": "aws_s3_bucket_versioning",
		"change": {
			"actions": ["update"],
			"after": {"versioning_configuration": [{"status": "Suspended"}]},
		},
	}]}
	count(deny) > 0 with input as plan
}

test_wildcard_iam_fails_closed if {
	plan := {"resource_changes": [{
		"address": "aws_iam_role_policy.lambda_inline",
		"type": "aws_iam_role_policy",
		"change": {
			"actions": ["update"],
			"after": {"policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "dynamodb:*", "Resource": "*"}]})},
		},
	}]}
	count(deny) > 0 with input as plan
}

test_apigw_missing_access_logs_fails_closed if {
	plan := {"resource_changes": [{
		"address": "aws_apigatewayv2_stage.default",
		"type": "aws_apigatewayv2_stage",
		"change": {
			"actions": ["update"],
			"after": {"access_log_settings": []},
		},
	}]}
	count(deny) > 0 with input as plan
}
