#!/usr/bin/env python3
"""
AWS IAM Policy Validation Script for BioLab.run SWE-AWZ-02-03

This script validates the IAM policy files for the workspace job role design.
It performs structural validation only - it does NOT connect to AWS or prove
actual authorization behavior. For production validation, use AWS IAM Access
Analyzer or the IAM Policy Simulator.

Usage:
    python validation.py

Expected files in the same directory:
    - trust-policy.json
    - permissions-policy.json
    - permissions-boundary.json
"""

import json
import sys
import os
from typing import Dict, List, Any, Tuple, Set
from pathlib import Path


# =============================================================================
# CONFIGURATION - Illustrative values from the assignment
# =============================================================================
ILLUSTRATIVE_ACCOUNT_ID = "123456789012"
ILLUSTRATIVE_REGION = "us-east-1"
WORKSPACE_ID = "workspace-a"
INPUT_BUCKET = "biolab-workspace-a-input"
OUTPUT_BUCKET = "biolab-workspace-a-output"
ROLE_NAME = "BioLabWorkspaceAJobRole"
PLATFORM_ROLE = "BioLabRunPlatformRole"
EXTERNAL_ID = "biolab-workspace-a"

# Expected ARNs
EXPECTED_BUCKET_ARNS = {
    f"arn:aws:s3:::{INPUT_BUCKET}",
    f"arn:aws:s3:::{OUTPUT_BUCKET}"
}
EXPECTED_OBJECT_ARNS = {
    f"arn:aws:s3:::{INPUT_BUCKET}/*",
    f"arn:aws:s3:::{OUTPUT_BUCKET}/*"
}
ALL_EXPECTED_S3_ARNS = EXPECTED_BUCKET_ARNS | EXPECTED_OBJECT_ARNS

# Expected trust principal
EXPECTED_TRUST_PRINCIPAL = f"arn:aws:iam::{ILLUSTRATIVE_ACCOUNT_ID}:role/{PLATFORM_ROLE}"

# Permissions policy - expected allowed actions (bucket-level)
EXPECTED_BUCKET_ACTIONS = {
    "s3:ListBucket",
    "s3:ListBucketVersions",
    "s3:GetBucketLocation",
    "s3:GetBucketVersioning"
}

# Permissions policy - expected allowed actions (object-level input)
EXPECTED_INPUT_OBJECT_ACTIONS = {
    "s3:GetObject",
    "s3:GetObjectVersion",
    "s3:GetObjectVersionTagging",
    "s3:GetObjectTagging",
    "s3:GetObjectRetention",
    "s3:GetObjectLegalHold"
}

# Permissions policy - expected allowed actions (object-level output)
EXPECTED_OUTPUT_OBJECT_ACTIONS = {
    "s3:PutObject",
    "s3:PutObjectTagging",
    "s3:PutObjectRetention",
    "s3:PutObjectLegalHold",
    "s3:AbortMultipartUpload",
    "s3:ListMultipartUploadParts"
}

# Permissions policy - expected allowed actions (multipart upload)
EXPECTED_MULTIPART_ACTIONS = {
    "s3:CreateMultipartUpload",
    "s3:UploadPart",
    "s3:CompleteMultipartUpload",
    "s3:AbortMultipartUpload"
}

ALL_EXPECTED_ACTIONS = (
    EXPECTED_BUCKET_ACTIONS |
    EXPECTED_INPUT_OBJECT_ACTIONS |
    EXPECTED_OUTPUT_OBJECT_ACTIONS |
    EXPECTED_MULTIPART_ACTIONS
)

# Dangerous actions that should NOT appear
DANGEROUS_ACTIONS = {
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
    "s3:DeleteBucket",
    "s3:PutBucketPolicy",
    "s3:DeleteBucketPolicy",
    "s3:PutBucketAcl",
    "s3:PutBucketVersioning",
    "s3:PutBucketPublicAccessBlock",
    "s3:PutEncryptionConfiguration",
    "s3:PutLifecycleConfiguration",
    "s3:PutReplicationConfiguration",
    "s3:PutMetricsConfiguration",
    "s3:PutAnalyticsConfiguration",
    "s3:PutInventoryConfiguration",
    "s3:PutObjectAcl",
    "s3:PutObjectVersionAcl",
    "iam:*",
    "ec2:*",
    "batch:*",
    "sts:AssumeRole*",  # Only specific AssumeRole with conditions allowed
    "*"
}

# Administrative actions that should not be in workspace job role
ADMIN_ACTIONS = {
    "iam:CreateRole",
    "iam:DeleteRole",
    "iam:AttachRolePolicy",
    "iam:DetachRolePolicy",
    "iam:PutRolePolicy",
    "iam:DeleteRolePolicy",
    "iam:PassRole",
    "ec2:RunInstances",
    "ec2:TerminateInstances",
    "batch:SubmitJob",
    "batch:TerminateJob",
    "batch:CreateComputeEnvironment",
    "batch:DeleteComputeEnvironment",
    "batch:UpdateComputeEnvironment",
    "batch:CreateJobQueue",
    "batch:DeleteJobQueue",
    "batch:UpdateJobQueue",
    "batch:RegisterJobDefinition",
    "batch:DeregisterJobDefinition",
}


class ValidationResult:
    """Tracks validation results for a single check."""
    def __init__(self, check_name: str, passed: bool, message: str, details: str = ""):
        self.check_name = check_name
        self.passed = passed
        self.message = message
        self.details = details

    def __str__(self):
        status = "PASS" if self.passed else "FAIL"
        return f"[{status}] {self.check_name}: {self.message}"


class PolicyValidator:
    """Validates IAM policy files for the BioLab.run workspace job role."""

    def __init__(self, policy_dir: Path):
        self.policy_dir = policy_dir
        self.results: List[ValidationResult] = []
        self.policies: Dict[str, Dict] = {}

    def add_result(self, check_name: str, passed: bool, message: str, details: str = ""):
        """Record a validation result."""
        result = ValidationResult(check_name, passed, message, details)
        self.results.append(result)
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"  {status} {check_name}: {message}")
        if details and not passed:
            print(f"      Details: {details}")

    def load_policy(self, filename: str) -> Dict:
        """Load and parse a JSON policy file."""
        filepath = self.policy_dir / filename
        try:
            with open(filepath, 'r') as f:
                policy = json.load(f)
            self.add_result(f"Load {filename}", True, "Valid JSON syntax")
            return policy
        except json.JSONDecodeError as e:
            self.add_result(f"Load {filename}", False, f"Invalid JSON: {e}")
            return {}
        except FileNotFoundError:
            self.add_result(f"Load {filename}", False, f"File not found: {filepath}")
            return {}

    def validate_policy_structure(self, policy: Dict, policy_name: str) -> bool:
        """Validate basic IAM policy structure."""
        all_passed = True

        # Check Version
        if policy.get("Version") != "2012-10-17":
            self.add_result(
                f"{policy_name} Version",
                False,
                f"Expected Version '2012-10-17', got '{policy.get('Version')}'"
            )
            all_passed = False
        else:
            self.add_result(f"{policy_name} Version", True, "Correct Version '2012-10-17'")

        # Check Statement exists and is a list
        statements = policy.get("Statement")
        if not statements:
            self.add_result(f"{policy_name} Statement", False, "Missing 'Statement' key")
            all_passed = False
        elif not isinstance(statements, list):
            self.add_result(f"{policy_name} Statement", False, "'Statement' must be a list")
            all_passed = False
        else:
            self.add_result(f"{policy_name} Statement", True, "Statement is a list")
            # Validate each statement
            for i, stmt in enumerate(statements):
                if not self.validate_statement_structure(stmt, f"{policy_name} Statement[{i}]"):
                    all_passed = False

        return all_passed

    def validate_statement_structure(self, stmt: Dict, context: str) -> bool:
        """Validate a single policy statement structure."""
        all_passed = True

        # Required fields - trust policies don't need Resource, deny statements can use NotAction
        required_fields = ["Sid", "Effect"]
        
        # Check for Action or NotAction
        if "Action" not in stmt and "NotAction" not in stmt:
            self.add_result(f"{context} Action/NotAction", False, "Missing required field 'Action' or 'NotAction'")
            all_passed = False
        else:
            self.add_result(f"{context} Action/NotAction", True, "Present")
        
        # Resource is required for permissions policies, not for trust policies
        # We'll check this in the specific policy validators
        for field in required_fields:
            if field not in stmt:
                self.add_result(f"{context} {field}", False, f"Missing required field '{field}'")
                all_passed = False
            else:
                self.add_result(f"{context} {field}", True, f"Present")

        # Effect must be Allow or Deny
        effect = stmt.get("Effect")
        if effect not in ("Allow", "Deny"):
            self.add_result(f"{context} Effect value", False, f"Effect must be 'Allow' or 'Deny', got '{effect}'")
            all_passed = False
        else:
            self.add_result(f"{context} Effect value", True, f"Valid Effect: {effect}")

        return all_passed

    def validate_trust_policy(self, policy: Dict):
        """Validate the trust policy for the workspace job role."""
        print("\n=== Validating Trust Policy ===")

        statements = policy.get("Statement", [])
        if not statements:
            self.add_result("Trust Policy Statements", False, "No statements found")
            return

        stmt = statements[0]  # Expect single statement

        # Check Effect is Allow
        if stmt.get("Effect") != "Allow":
            self.add_result("Trust Policy Effect", False, "Trust policy must Allow assumption")
        else:
            self.add_result("Trust Policy Effect", True, "Effect is Allow")

        # Check Action is sts:AssumeRole
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        if "sts:AssumeRole" not in actions:
            self.add_result("Trust Policy Action", False, "Must allow sts:AssumeRole")
        else:
            self.add_result("Trust Policy Action", True, "Allows sts:AssumeRole")

        # Check Principal is the BioLab.run platform role
        principal = stmt.get("Principal", {})
        aws_principals = principal.get("AWS", [])
        if isinstance(aws_principals, str):
            aws_principals = [aws_principals]

        if EXPECTED_TRUST_PRINCIPAL not in aws_principals:
            self.add_result(
                "Trust Policy Principal",
                False,
                f"Expected principal '{EXPECTED_TRUST_PRINCIPAL}', got {aws_principals}"
            )
        else:
            self.add_result("Trust Policy Principal", True, f"Correct principal: {EXPECTED_TRUST_PRINCIPAL}")

        # Check for wildcard principal (dangerous)
        if "*" in aws_principals:
            self.add_result("Trust Policy Wildcard Principal", False, "Wildcard principal (*) is dangerous!")
        else:
            self.add_result("Trust Policy Wildcard Principal", True, "No wildcard principal")

        # Check Condition: ExternalId
        condition = stmt.get("Condition", {})
        string_equals = condition.get("StringEquals", {})
        external_id = string_equals.get("sts:ExternalId")
        if external_id != EXTERNAL_ID:
            self.add_result(
                "Trust Policy ExternalId",
                False,
                f"Expected ExternalId '{EXTERNAL_ID}', got '{external_id}'"
            )
        else:
            self.add_result("Trust Policy ExternalId", True, f"Correct ExternalId: {EXTERNAL_ID}")

        # Check Condition: ArnLike for principal ARN
        arn_like = condition.get("ArnLike", {})
        principal_arn = arn_like.get("aws:PrincipalArn")
        if principal_arn != EXPECTED_TRUST_PRINCIPAL:
            self.add_result(
                "Trust Policy ArnLike",
                False,
                f"Expected ArnLike principal '{EXPECTED_TRUST_PRINCIPAL}', got '{principal_arn}'"
            )
        else:
            self.add_result("Trust Policy ArnLike", True, f"Correct ArnLike condition")

    def validate_permissions_policy(self, policy: Dict):
        """Validate the permissions policy for least-privilege S3 access."""
        print("\n=== Validating Permissions Policy ===")

        statements = policy.get("Statement", [])
        if not statements:
            self.add_result("Permissions Policy Statements", False, "No statements found")
            return

        # Track all resources and actions found
        found_bucket_resources: Set[str] = set()
        found_object_resources: Set[str] = set()
        found_actions: Set[str] = set()
        found_dangerous_actions: Set[str] = set()
        found_admin_actions: Set[str] = set()

        for i, stmt in enumerate(statements):
            if stmt.get("Effect") != "Allow":
                continue  # Only validate Allow statements for permissions

            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]

            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]

            # Check each action
            for action in actions:
                found_actions.add(action)

                # Check for dangerous actions - exact match or prefix match for wildcard patterns
                # But exclude actions that are in our expected allowlist
                if action in ALL_EXPECTED_ACTIONS:
                    is_dangerous = False
                else:
                    is_dangerous = False
                    if action in DANGEROUS_ACTIONS:
                        is_dangerous = True
                    else:
                        for d in DANGEROUS_ACTIONS:
                            if d.endswith("*"):
                                prefix = d[:-1]  # Remove the *
                                if action.startswith(prefix):
                                    is_dangerous = True
                                    break
                if is_dangerous:
                    found_dangerous_actions.add(action)

                # Check for admin actions
                if action in ADMIN_ACTIONS or any(action.startswith(a.replace("*", "")) for a in ADMIN_ACTIONS if a.endswith("*")):
                    found_admin_actions.add(action)

            # Check each resource
            for resource in resources:
                if resource.endswith("/*"):
                    found_object_resources.add(resource)
                else:
                    found_bucket_resources.add(resource)

                # Check for wildcard resources
                if resource == "*" or resource == "arn:aws:s3:::*":
                    self.add_result(
                        f"Permissions Policy Resource Wildcard [{i}]",
                        False,
                        f"Wildcard resource '{resource}' permits access to all buckets!"
                    )
                elif resource.endswith("/*") and not any(resource.startswith(exp.rstrip("/*")) for exp in ALL_EXPECTED_S3_ARNS):
                    self.add_result(
                        f"Permissions Policy Unexpected Object Resource [{i}]",
                        False,
                        f"Object resource '{resource}' not in expected workspace buckets"
                    )

        # Verify bucket-level resources
        if found_bucket_resources == EXPECTED_BUCKET_ARNS:
            self.add_result("Permissions Policy Bucket Resources", True, "Exactly the two expected bucket ARNs")
        else:
            missing = EXPECTED_BUCKET_ARNS - found_bucket_resources
            extra = found_bucket_resources - EXPECTED_BUCKET_ARNS
            msg_parts = []
            if missing:
                msg_parts.append(f"Missing: {missing}")
            if extra:
                msg_parts.append(f"Unexpected: {extra}")
            self.add_result(
                "Permissions Policy Bucket Resources",
                False,
                "; ".join(msg_parts) if msg_parts else "Mismatch"
            )

        # Verify object-level resources
        if found_object_resources == EXPECTED_OBJECT_ARNS:
            self.add_result("Permissions Policy Object Resources", True, "Exactly the two expected object ARN patterns")
        else:
            missing = EXPECTED_OBJECT_ARNS - found_object_resources
            extra = found_object_resources - EXPECTED_OBJECT_ARNS
            msg_parts = []
            if missing:
                msg_parts.append(f"Missing: {missing}")
            if extra:
                msg_parts.append(f"Unexpected: {extra}")
            self.add_result(
                "Permissions Policy Object Resources",
                False,
                "; ".join(msg_parts) if msg_parts else "Mismatch"
            )

        # Check for cross-workspace references
        cross_workspace = [r for r in found_bucket_resources | found_object_resources if "workspace-b" in r.lower() or "workspace-c" in r.lower()]
        if cross_workspace:
            self.add_result("Permissions Policy Cross-Workspace", False, f"Cross-workspace references found: {cross_workspace}")
        else:
            self.add_result("Permissions Policy Cross-Workspace", True, "No cross-workspace bucket references")

        # Check dangerous actions
        if found_dangerous_actions:
            self.add_result("Permissions Policy Dangerous Actions", False, f"Dangerous actions found: {found_dangerous_actions}")
        else:
            self.add_result("Permissions Policy Dangerous Actions", True, "No dangerous actions detected")

        # Check admin actions
        if found_admin_actions:
            self.add_result("Permissions Policy Admin Actions", False, f"Administrative actions found: {found_admin_actions}")
        else:
            self.add_result("Permissions Policy Admin Actions", True, "No administrative actions detected")

        # Verify expected actions are present (at minimum)
        missing_actions = ALL_EXPECTED_ACTIONS - found_actions
        if missing_actions:
            self.add_result("Permissions Policy Expected Actions", False, f"Missing expected actions: {missing_actions}")
        else:
            self.add_result("Permissions Policy Expected Actions", True, "All expected actions present")

        # Check Condition: aws:ResourceAccount
        for i, stmt in enumerate(statements):
            condition = stmt.get("Condition", {})
            string_equals = condition.get("StringEquals", {})
            resource_account = string_equals.get("aws:ResourceAccount")
            if resource_account != ILLUSTRATIVE_ACCOUNT_ID:
                self.add_result(
                    f"Permissions Policy ResourceAccount Condition [{i}]",
                    False,
                    f"Missing or incorrect aws:ResourceAccount condition: got '{resource_account}', expected '{ILLUSTRATIVE_ACCOUNT_ID}'"
                )
            else:
                self.add_result(
                    f"Permissions Policy ResourceAccount Condition [{i}]",
                    True,
                    f"Correct aws:ResourceAccount condition: {ILLUSTRATIVE_ACCOUNT_ID}"
                )

    def validate_permissions_boundary(self, policy: Dict):
        """Validate the permissions boundary policy."""
        print("\n=== Validating Permissions Boundary ===")

        statements = policy.get("Statement", [])
        if not statements:
            self.add_result("Permissions Boundary Statements", False, "No statements found")
            return

        # Check for Allow statement with correct resources
        allow_stmt = None
        deny_stmt = None
        for stmt in statements:
            if stmt.get("Effect") == "Allow":
                allow_stmt = stmt
            elif stmt.get("Effect") == "Deny":
                deny_stmt = stmt

        if not allow_stmt:
            self.add_result("Permissions Boundary Allow Statement", False, "Missing Allow statement")
        else:
            self.add_result("Permissions Boundary Allow Statement", True, "Allow statement present")

            # Verify resources in Allow
            resources = allow_stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            found_resources = set(resources)
            if found_resources == ALL_EXPECTED_S3_ARNS:
                self.add_result("Permissions Boundary Allow Resources", True, "Correct resource scope")
            else:
                self.add_result("Permissions Boundary Allow Resources", False, f"Resource mismatch: {found_resources}")

            # Verify actions in Allow
            actions = allow_stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            found_actions = set(actions)
            if ALL_EXPECTED_ACTIONS.issubset(found_actions):
                self.add_result("Permissions Boundary Allow Actions", True, "All expected actions allowed")
            else:
                missing = ALL_EXPECTED_ACTIONS - found_actions
                self.add_result("Permissions Boundary Allow Actions", False, f"Missing actions: {missing}")

            # Verify ResourceAccount condition
            condition = allow_stmt.get("Condition", {})
            string_equals = condition.get("StringEquals", {})
            if string_equals.get("aws:ResourceAccount") == ILLUSTRATIVE_ACCOUNT_ID:
                self.add_result("Permissions Boundary ResourceAccount", True, "Correct condition")
            else:
                self.add_result("Permissions Boundary ResourceAccount", False, "Missing or incorrect aws:ResourceAccount")

        # Check Deny statement with NotAction
        if not deny_stmt:
            self.add_result("Permissions Boundary Deny Statement", False, "Missing Deny statement (defense in depth)")
        else:
            self.add_result("Permissions Boundary Deny Statement", True, "Deny statement present")

            not_actions = deny_stmt.get("NotAction", [])
            if isinstance(not_actions, str):
                not_actions = [not_actions]

            # Should deny everything except S3 actions and sts:AssumeRole
            expected_not_actions = ALL_EXPECTED_ACTIONS | {"sts:AssumeRole"}
            if set(not_actions) == expected_not_actions:
                self.add_result("Permissions Boundary NotAction", True, "Correct NotAction list")
            else:
                self.add_result("Permissions Boundary NotAction", False, f"NotAction mismatch: {not_actions}")

            # Resource should be "*"
            deny_resources = deny_stmt.get("Resource", [])
            if deny_resources == "*" or deny_resources == ["*"]:
                self.add_result("Permissions Boundary Deny Resource", True, "Deny applies to all resources")
            else:
                self.add_result("Permissions Boundary Deny Resource", False, f"Unexpected deny resource: {deny_resources}")

    def validate_cross_file_consistency(self):
        """Validate consistency across all policy files."""
        print("\n=== Validating Cross-File Consistency ===")

        # Check that permissions policy resources match boundary
        perm_policy = self.policies.get("permissions-policy.json", {})
        bound_policy = self.policies.get("permissions-boundary.json", {})

        if perm_policy and bound_policy:
            perm_resources = set()
            for stmt in perm_policy.get("Statement", []):
                if stmt.get("Effect") == "Allow":
                    resources = stmt.get("Resource", [])
                    if isinstance(resources, str):
                        resources = [resources]
                    perm_resources.update(resources)

            bound_allow = None
            for stmt in bound_policy.get("Statement", []):
                if stmt.get("Effect") == "Allow":
                    bound_allow = stmt
                    break

            if bound_allow:
                bound_resources = set(bound_allow.get("Resource", []))
                if isinstance(bound_resources, str):
                    bound_resources = {bound_resources}

                if perm_resources.issubset(bound_resources):
                    self.add_result("Cross-File Resource Consistency", True, "Permissions policy resources within boundary")
                else:
                    extra = perm_resources - bound_resources
                    self.add_result("Cross-File Resource Consistency", False, f"Permissions policy has resources outside boundary: {extra}")

    def run_validation(self) -> bool:
        """Run all validations and return overall success."""
        print("=" * 70)
        print("BioLab.run SWE-AWZ-02-03 IAM Policy Validation")
        print("=" * 70)
        print(f"Policy directory: {self.policy_dir}")
        print(f"Illustrative Account: {ILLUSTRATIVE_ACCOUNT_ID}")
        print(f"Illustrative Region: {ILLUSTRATIVE_REGION}")
        print(f"Workspace: {WORKSPACE_ID}")
        print(f"Input Bucket: {INPUT_BUCKET}")
        print(f"Output Bucket: {OUTPUT_BUCKET}")
        print(f"Role Name: {ROLE_NAME}")
        print("=" * 70)

        # Load all policies
        policy_files = [
            "trust-policy.json",
            "permissions-policy.json",
            "permissions-boundary.json"
        ]

        for pf in policy_files:
            self.policies[pf] = self.load_policy(pf)

        # Validate each policy
        for pf in policy_files:
            policy = self.policies.get(pf, {})
            if policy:
                self.validate_policy_structure(policy, pf.replace(".json", "").title())

        # Specific validations
        if "trust-policy.json" in self.policies:
            self.validate_trust_policy(self.policies["trust-policy.json"])

        if "permissions-policy.json" in self.policies:
            self.validate_permissions_policy(self.policies["permissions-policy.json"])

        if "permissions-boundary.json" in self.policies:
            self.validate_permissions_boundary(self.policies["permissions-boundary.json"])

        # Cross-file validation
        self.validate_cross_file_consistency()

        # Summary
        print("\n" + "=" * 70)
        print("VALIDATION SUMMARY")
        print("=" * 70)

        passed = sum(1 for r in self.results if r.passed)
        failed = sum(1 for r in self.results if not r.passed)
        total = len(self.results)

        print(f"Total Checks: {total}")
        print(f"Passed: {passed}")
        print(f"Failed: {failed}")

        if failed > 0:
            print("\nFAILED CHECKS:")
            for r in self.results:
                if not r.passed:
                    print(f"  ✗ {r.check_name}: {r.message}")
                    if r.details:
                        print(f"    {r.details}")

        print("\n" + "=" * 70)
        print("IMPORTANT NOTES:")
        print("=" * 70)
        print("1. This script performs STRUCTURAL validation only.")
        print("2. It does NOT connect to AWS or prove actual authorization.")
        print("3. For production validation, use:")
        print("   - AWS IAM Access Analyzer (policy validation)")
        print("   - AWS IAM Policy Simulator")
        print("   - AWS CLI: aws iam validate-policy")
        print("4. All values are ILLUSTRATIVE - replace with real values for production.")
        print("=" * 70)

        return failed == 0


def main():
    """Main entry point."""
    script_dir = Path(__file__).parent
    validator = PolicyValidator(script_dir)
    success = validator.run_validation()

    # Exit code for CI/CD
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()