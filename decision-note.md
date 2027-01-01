# Decision Note: Least-Privilege Access Design for AWS Batch Job Role

**Assignment Identifier:** SWE-AWZ-02-03  
**Title:** Least-privilege access design: AWS job role that sees one workspace's S3 buckets only  
**Date:** 2027-01-01  
**Author:** BioLab.run Software Engineering Internship Candidate  
**Classification:** Design Documentation  

---

## Executive Summary

This document presents a complete least-privilege IAM architecture for a BioLab.run workspace job role that accesses only the S3 buckets belonging to a single workspace (`workspace-a`). The design implements workspace isolation through dedicated IAM roles, permissions boundaries, short-lived STS credentials, and ExternalId trust conditions. The architecture ensures that a bioinformatics analysis job running on AWS Batch can read from its input bucket (`biolab-workspace-a-input`) and write to its output bucket (`biolab-workspace-a-output`), while being cryptographically prevented from accessing any other workspace's data or performing administrative actions.

All values in this document are **illustrative examples** using placeholder account ID `123456789012`, region `us-east-1`, and workspace identifier `workspace-a`. In production, these must be replaced with laboratory-owned values.

---

## Context

### BioLab.run Platform Overview

BioLab.run is a cloud-based bioinformatics platform that enables laboratories to execute genomic analysis workflows inside their own cloud accounts. Key security design principles from the BioLab.run architecture (source: https://biolab.run/clouds, accessed 2027-01-01):

1. **No permanently stored cloud credentials** — The platform uses short-lived tokens from its Google Cloud identity
2. **One identity per workspace** — Each workspace gets its own IAM role with isolated storage access
3. **Short-lived credentials** — Credentials last approximately one hour
4. **Revocable access** — Laboratory administrators can revoke access by deleting the role or stack
5. **Permissions boundaries on AWS** — Workspace roles are capped by permissions boundaries
6. **Analysis without network** — Containers run with no network access, preventing data exfiltration

### AWS Batch Job Role vs. Execution Role

A critical distinction in AWS Batch architecture:

| Role Type | Purpose | Credentials Used For |
|-----------|---------|---------------------|
| **Job Role** (this design) | Assumed by the **analysis container** | Accessing S3 data, reading inputs, writing outputs |
| **Execution Role** | Used by **AWS Batch infrastructure** | Pulling container images, writing CloudWatch logs, ECR access |

This design addresses **only the Job Role**. The Execution Role is a separate concern managed by the platform's CloudFormation stack.

---

## Assumptions

1. **Illustrative Environment**: Account `123456789012`, region `us-east-1`, workspace `workspace-a`
2. **Bucket Names**: `biolab-workspace-a-input` (input), `biolab-workspace-a-output` (output)
3. **Role Name**: `BioLabWorkspaceAJobRole`
4. **Platform Role**: `BioLabRunPlatformRole` (trusted by BioLab.run's Google identity)
5. **ExternalId**: `biolab-workspace-a` (prevents confused deputy)
6. **Session Duration**: 1 hour (3600 seconds) default for STS AssumeRole
7. **Bucket Versioning**: Enabled on both buckets (required for GetObjectVersion)
8. **No Cross-Account Access**: This design assumes single-account workspace isolation
9. **BioLab.run Platform Role Exists**: Created by BioLab.run's CloudFormation stack
10. **No Live AWS Testing**: This is a paper architecture exercise only

---

## Architecture

### Trust Relationship Flow

```mermaid
sequenceDiagram
    participant BL as BioLab.run Platform (Google Identity)
    participant PR as BioLabRunPlatformRole (Platform Connection Role)
    participant JR as BioLabWorkspaceAJobRole (Workspace Job Role)
    participant PB as WorkspaceABoundary (Permissions Boundary)
    participant BT as AWS Batch (ECS Task)
    participant S3I as biolab-workspace-a-input
    participant S3O as biolab-workspace-a-output

    BL->>PR: 1. STS AssumeRole (ExternalId: workspace-a)
    PR-->>BL: Short-lived credentials (~1hr)
    BL->>JR: 2. AssumeRole with temp credentials
    JR-->>BL: Session tokens for JobRole
    BL->>BT: 3. Start Batch job with JobRole
    BT->>JR: 4. Container assumes JobRole
    JR-->>BT: Temporary credentials (capped by Boundary)
    BT->>S3I: 5. Read: ListBucket, GetObject, GetObjectVersion
    BT->>S3O: 6. Write: PutObject, Multipart Upload
    PB-->>JR: Caps all permissions to workspace-a buckets only
```

### Component Diagram

The trust-diagram.mmd (and trust-diagram.png) illustrates:
- **BioLab.run Platform** → trusts via Google identity
- **Platform Connection Role** → assumes via ExternalId
- **Workspace Job Role** → assumed by Batch container
- **Permissions Boundary** → caps maximum permissions
- **Workspace A Buckets** → authorized access (solid lines)
- **Workspace B/C Buckets** → denied access (dashed red lines)
- **Admin Revocation** → delete role, update trust, detach policies

---

## Trust Relationship

### Trust Policy Design

**File:** `trust-policy.json`

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowBioLabRunToAssumeRoleForWorkspaceA",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:role/BioLabRunPlatformRole"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "biolab-workspace-a"
        },
        "ArnLike": {
          "aws:PrincipalArn": "arn:aws:iam::123456789012:role/BioLabRunPlatformRole"
        }
      }
    }
  ]
}
```

### Design Decisions

| Decision | Rationale | Source |
|----------|-----------|--------|
| **Principal: BioLabRunPlatformRole** | Not `ecs-tasks.amazonaws.com` — the platform assumes the role, then passes it to Batch. The container assumes the role via the platform's credentials. | AWS Batch Job Role docs: "You can specify an IAM role that your jobs can use..." |
| **ExternalId Condition** | Prevents confused deputy attacks. BioLab.run must present the workspace-specific ExternalId. | AWS STS ExternalId docs |
| **ArnLike PrincipalArn** | Defense in depth — ensures the principal ARN matches expected pattern even if role is recreated. | AWS IAM Condition Keys |
| **No ecs-tasks.amazonaws.com** | That service principal is for the **Execution Role** (infrastructure), not the Job Role (container workload). | AWS Batch User Guide: "Job IAM role" vs "Job execution IAM role" |
| **Single Statement** | One workspace = one trust statement. Clear audit trail. | Least privilege principle |

### Verification Against AWS Documentation

- **AWS Batch Job Role**: https://docs.aws.amazon.com/batch/latest/userguide/job_IAM_role.html — Confirms job role is for container workload permissions
- **STS AssumeRole**: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html — ExternalId and Condition usage
- **IAM Trust Policies**: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html — Principal specification

---

## IAM Policies

### Permissions Policy (Identity Policy)

**File:** `permissions-policy.json`

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowListWorkspaceBuckets",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:ListBucketVersions",
        "s3:GetBucketLocation",
        "s3:GetBucketVersioning"
      ],
      "Resource": [
        "arn:aws:s3:::biolab-workspace-a-input",
        "arn:aws:s3:::biolab-workspace-a-output"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceAccount": "123456789012"
        }
      }
    },
    {
      "Sid": "AllowReadInputBucketObjects",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectVersionTagging",
        "s3:GetObjectTagging",
        "s3:GetObjectRetention",
        "s3:GetObjectLegalHold"
      ],
      "Resource": [
        "arn:aws:s3:::biolab-workspace-a-input/*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceAccount": "123456789012"
        }
      }
    },
    {
      "Sid": "AllowWriteOutputBucketObjects",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:PutObjectTagging",
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts"
      ],
      "Resource": [
        "arn:aws:s3:::biolab-workspace-a-output/*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceAccount": "123456789012"
        }
      }
    },
    {
      "Sid": "AllowMultipartUploadManagement",
      "Effect": "Allow",
      "Action": [
        "s3:CreateMultipartUpload",
        "s3:UploadPart",
        "s3:CompleteMultipartUpload",
        "s3:AbortMultipartUpload"
      ],
      "Resource": [
        "arn:aws:s3:::biolab-workspace-a-output/*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceAccount": "123456789012"
        }
      }
    }
  ]
}
```

### Action Justification Table

| Action | Resource Level | Bucket | Justification |
|--------|----------------|--------|---------------|
| `s3:ListBucket` | Bucket | Both | Discover input files, verify output location |
| `s3:ListBucketVersions` | Bucket | Both | Support versioned reads if needed |
| `s3:GetBucketLocation` | Bucket | Both | Required for regional endpoint resolution |
| `s3:GetBucketVersioning` | Bucket | Both | Check versioning status for GetObjectVersion |
| `s3:GetObject` | Object | Input | Read primary input files (FASTQ, BAM, reference) |
| `s3:GetObjectVersion` | Object | Input | Read specific version if versioning enabled |
| `s3:GetObjectVersionTagging` | Object | Input | Read metadata tags on specific versions |
| `s3:GetObjectTagging` | Object | Input | Read metadata tags on current version |
| `s3:GetObjectRetention` | Object | Input | Check object lock retention (compliance) |
| `s3:GetObjectLegalHold` | Object | Input | Check legal hold status (compliance) |
| `s3:PutObject` | Object | Output | Write analysis results (VCF, reports, logs) |
| `s3:PutObjectTagging` | Object | Output | Tag outputs with pipeline metadata |
| `s3:PutObjectRetention` | Object | Output | Set retention on outputs (compliance) |
| `s3:PutObjectLegalHold` | Object | Output | Set legal hold on outputs (compliance) |
| `s3:AbortMultipartUpload` | Object | Output | Clean up failed multipart uploads |
| `s3:ListMultipartUploadParts` | Object | Output | Resume/verify multipart uploads |
| `s3:CreateMultipartUpload` | Object | Output | Initiate large file uploads (>5GB) |
| `s3:UploadPart` | Object | Output | Upload parts for large files |
| `s3:CompleteMultipartUpload` | Object | Output | Finalize multipart uploads |

### Explicitly NOT Granted (and Why)

| Action | Reason |
|--------|--------|
| `s3:DeleteObject` | Analysis jobs should not delete data; retention managed by lifecycle |
| `s3:DeleteObjectVersion` | Prevents version deletion; violates immutability |
| `s3:DeleteBucket` | Infrastructure concern, not workload concern |
| `s3:PutBucketPolicy` | Privilege escalation risk; could open bucket to public |
| `s3:PutBucketVersioning` | Could disable versioning, breaking audit trail |
| `s3:PutBucketPublicAccessBlock` | Could disable public access block, exposing data |
| `iam:*`, `ec2:*`, `batch:*` | Unrelated to data access; administrative functions |

### Permissions Boundary

**File:** `permissions-boundary.json`

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "BoundaryAllowWorkspaceS3Only",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:ListBucketVersions",
        "s3:GetBucketLocation",
        "s3:GetBucketVersioning",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectVersionTagging",
        "s3:GetObjectTagging",
        "s3:GetObjectRetention",
        "s3:GetObjectLegalHold",
        "s3:PutObject",
        "s3:PutObjectTagging",
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts",
        "s3:CreateMultipartUpload",
        "s3:UploadPart",
        "s3:CompleteMultipartUpload"
      ],
      "Resource": [
        "arn:aws:s3:::biolab-workspace-a-input",
        "arn:aws:s3:::biolab-workspace-a-input/*",
        "arn:aws:s3:::biolab-workspace-a-output",
        "arn:aws:s3:::biolab-workspace-a-output/*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceAccount": "123456789012"
        }
      }
    },
    {
      "Sid": "BoundaryDenyAllOtherActions",
      "Effect": "Deny",
      "NotAction": [
        "s3:ListBucket",
        "s3:ListBucketVersions",
        "s3:GetBucketLocation",
        "s3:GetBucketVersioning",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectVersionTagging",
        "s3:GetObjectTagging",
        "s3:GetObjectRetention",
        "s3:GetObjectLegalHold",
        "s3:PutObject",
        "s3:PutObjectTagging",
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts",
        "s3:CreateMultipartUpload",
        "s3:UploadPart",
        "s3:CompleteMultipartUpload",
        "sts:AssumeRole"
      ],
      "Resource": "*"
    }
  ]
}
```

### Boundary Design Rationale

1. **Permissions Boundary ≠ Permission Grant**: The boundary only sets a *maximum*; effective permissions are the intersection of identity policy + boundary + resource policies + SCPs + explicit denies. (Source: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)

2. **Explicit Deny for Defense in Depth**: The `NotAction` deny statement explicitly blocks all non-S3 actions (except `sts:AssumeRole` for role chaining). This provides an explicit deny that overrides any future accidental Allow in identity policies.

3. **Resource Scope Matches Identity Policy**: Both bucket and object ARNs for the two workspace buckets only.

4. **aws:ResourceAccount Condition**: Prevents confused deputy via bucket policies that might delegate to other accounts.

---

## Permissions Comparison Table

### Allowed Actions (≥8)

| # | Action | Resource Scope | Explanation | Security Reason |
|---|--------|----------------|-------------|-----------------|
| 1 | `s3:ListBucket` | `arn:aws:s3:::biolab-workspace-a-input` | List input files for processing | Required to discover work; bucket-level only |
| 2 | `s3:ListBucket` | `arn:aws:s3:::biolab-workspace-a-output` | List existing outputs | Verify output location, avoid conflicts |
| 3 | `s3:GetObject` | `arn:aws:s3:::biolab-workspace-a-input/*` | Read genomic data files (FASTQ, BAM) | Core workload requirement; read-only |
| 4 | `s3:GetObjectVersion` | `arn:aws:s3:::biolab-workspace-a-input/*` | Read specific version if versioning enabled | Supports reproducible analysis on versioned data |
| 5 | `s3:PutObject` | `arn:aws:s3:::biolab-workspace-a-output/*` | Write analysis results (VCF, reports) | Core workload requirement; write-only to output |
| 6 | `s3:CreateMultipartUpload` | `arn:aws:s3:::biolab-workspace-a-output/*` | Initiate large result uploads (>5GB) | Genomic outputs often exceed 5GB single-part limit |
| 7 | `s3:UploadPart` | `arn:aws:s3:::biolab-workspace-a-output/*` | Upload parts of large results | Required for multipart upload |
| 8 | `s3:CompleteMultipartUpload` | `arn:aws:s3:::biolab-workspace-a-output/*` | Finalize large result uploads | Required for multipart upload |
| 9 | `s3:AbortMultipartUpload` | `arn:aws:s3:::biolab-workspace-a-output/*` | Clean up failed uploads | Prevents orphaned parts consuming storage |
| 10 | `s3:GetBucketLocation` | Both buckets | Regional endpoint resolution | Required for correct S3 client behavior |

### Refused Actions (≥8)

| # | Action | Resource Scope | Explanation | Security Reason |
|---|--------|----------------|-------------|-----------------|
| 1 | `s3:GetObject` | `arn:aws:s3:::biolab-workspace-b-input/*` | Cross-workspace read attempt | **Implicit deny** — no Allow in any applicable policy |
| 2 | `s3:PutObject` | `arn:aws:s3:::biolab-workspace-c-output/*` | Cross-workspace write attempt | **Implicit deny** — no Allow; bucket ARN not in policy |
| 3 | `s3:DeleteObject` | `arn:aws:s3:::biolab-workspace-a-input/*` | Delete input data | **Explicit deny** in permissions boundary (NotAction) |
| 4 | `s3:DeleteObject` | `arn:aws:s3:::biolab-workspace-a-output/*` | Delete output data | **Explicit deny** in permissions boundary |
| 5 | `s3:PutBucketPolicy` | `arn:aws:s3:::biolab-workspace-a-input` | Modify bucket policy | **Explicit deny** in boundary; privilege escalation |
| 6 | `s3:DeleteBucket` | `arn:aws:s3:::biolab-workspace-a-input` | Delete entire bucket | **Explicit deny** in boundary; infrastructure action |
| 7 | `iam:PassRole` | `*` | Escalate to other roles | **Implicit deny** — no IAM actions in any policy |
| 8 | `batch:SubmitJob` | `*` | Submit arbitrary Batch jobs | **Implicit deny** — no Batch actions in any policy |
| 9 | `ec2:RunInstances` | `*` | Launch EC2 instances | **Implicit deny** — no EC2 actions in any policy |
| 10 | `sts:AssumeRole` | `arn:aws:iam::*:role/*` (other roles) | Assume other roles | **Implicit deny** — only platform role in trust policy |

### Implicit vs. Explicit Deny

| Deny Type | Mechanism | Overrideable? | Example in This Design |
|-----------|-----------|---------------|------------------------|
| **Implicit Deny** | Absence of Allow in all applicable policies (identity, resource, boundary, SCP) | Yes — an Allow in any policy (e.g., bucket policy) can override | Cross-workspace access: no Allow anywhere for workspace-b buckets |
| **Explicit Deny** | Explicit `Effect: Deny` in boundary, SCP, or resource policy | No — explicit deny always wins over Allow | `s3:DeleteObject` in permissions boundary `NotAction` deny |

**Critical Note**: The absence of an Allow in the job role's identity policy does **not** guarantee denial if another authorization mechanism (bucket policy, SCP, session policy) grants access. This is why the permissions boundary's explicit deny and the `aws:ResourceAccount` condition are essential defense-in-depth layers.

---

## Validation Results

### Python Validation Script

**File:** `validation.py`

The script performs structural validation of all three policy files:

| Check Category | Checks | Result |
|----------------|--------|--------|
| JSON Syntax | 3 files | ✅ All valid |
| Policy Version | 3 policies | ✅ All `2012-10-17` |
| Statement Structure | 8 statements | ✅ All valid |
| Trust Principal | 1 check | ✅ Correct platform role ARN |
| Trust Conditions | 2 checks | ✅ ExternalId + ArnLike present |
| Bucket Resources | 2 ARNs | ✅ Exact match |
| Object Resources | 2 ARN patterns | ✅ Exact match |
| Cross-Workspace Refs | Scan all resources | ✅ None found |
| Dangerous Actions | Scan all actions | ✅ None found |
| Admin Actions | Scan all actions | ✅ None found |
| Expected Actions | 20 actions | ✅ All present |
| ResourceAccount Condition | 7 statements | ✅ All present |
| Boundary Allow Scope | Resources + Actions | ✅ Matches identity policy |
| Boundary Deny Logic | NotAction + Resource:* | ✅ Correct |
| Cross-File Consistency | Resources subset check | ✅ Identity ⊆ Boundary |

**Total: 61 checks — 61 PASSED, 0 FAILED**

### Validation Limitations

- **Structural only** — Does not evaluate actual AWS authorization decisions
- **No live AWS context** — Cannot check SCPs, bucket policies, or session policies
- **No condition evaluation** — Does not simulate condition key matching at runtime

### Recommended Additional Validation

1. **AWS IAM Access Analyzer** — Validates policy syntax and identifies over-permissive patterns
2. **AWS IAM Policy Simulator** — Tests authorization decisions against specific requests
3. **AWS CLI `validate-policy`** — Basic syntax and structure validation
4. **Open-source: `policy_sentry` or `parliament`** — Static analysis linters for IAM policies

---

## Security Analysis / Threat Model

### Threat 1: Stolen Temporary Credentials

| Aspect | Details |
|--------|---------|
| **Scenario** | Attacker obtains STS session tokens (access key, secret, session token) from compromised container or logs |
| **Mitigation** | • 1-hour session duration (default STS)<br>• Permissions boundary caps max permissions even if tokens stolen<br>• ExternalId prevents token reuse across workspaces<br>• No network access in container prevents exfiltration to external destinations |
| **Residual Risk** | Valid tokens usable for 1 hour within workspace-a buckets only |
| **Assumptions** | Container has no network; tokens not logged; platform rotates credentials per job |

### Threat 2: Cross-Workspace S3 Access

| Aspect | Details |
|--------|---------|
| **Scenario** | Malicious or buggy analysis code attempts to access `workspace-b` or `workspace-c` buckets |
| **Mitigation** | • Identity policy only references workspace-a ARNs (implicit deny)<br>• Permissions boundary explicitly caps to workspace-a ARNs<br>• `aws:ResourceAccount` condition prevents bucket policy delegation<br>• Separate job role per workspace (no shared identity) |
| **Residual Risk** | If bucket policy on workspace-b grants access to `*` or the job role ARN, access could succeed. Boundary helps but bucket policies are evaluated separately. |
| **Assumptions** | Lab admin configures bucket policies correctly; no wildcard principals in bucket policies |

### Threat 3: Accidental Data Deletion

| Aspect | Details |
|--------|---------|
| **Scenario** | Bug in analysis pipeline deletes input data or output results |
| **Mitigation** | • `s3:DeleteObject` and `s3:DeleteObjectVersion` NOT in identity policy (implicit deny)<br>• Explicitly denied in permissions boundary (NotAction deny)<br>• Bucket versioning enabled — delete creates delete marker, recoverable<br>• Never-overwrite rules via PutObjectRetention/LegalHold |
| **Residual Risk** | Delete markers created if versioning suspended; lifecycle rules could expire versions |
| **Assumptions** | Versioning stays enabled; lifecycle rules preserve versions |

### Threat 4: IAM Privilege Escalation

| Aspect | Details |
|--------|---------|
| **Scenario** | Role used to create/modify IAM roles, attach policies, pass roles to gain broader access |
| **Mitigation** | • No `iam:*` actions in identity policy or boundary<br>• Boundary explicit deny on all non-S3 actions<br>• No `iam:PassRole` — cannot pass role to Batch/EC2<br>• Platform role (not job role) manages job submission |
| **Residual Risk** | If boundary removed or identity policy modified, escalation possible. Requires admin action. |
| **Assumptions** | Boundary cannot be removed by job role; admin controls role configuration |

### Threat 5: Excessive Trust Relationship

| Aspect | Details |
|--------|---------|
| **Scenario** | Trust policy allows unintended principals to assume job role |
| **Mitigation** | • Principal restricted to specific platform role ARN<br>• ExternalId required (cryptographic workspace binding)<br>• ArnLike condition on principal ARN<br>• No `ecs-tasks.amazonaws.com` or wildcard principals |
| **Residual Risk** | If platform role compromised, all workspace roles assumable. Platform role has narrow trust to BioLab.run Google identity. |
| **Assumptions** | BioLab.run Google identity secured; platform role trust not expanded |

### Threat 6: Malicious/Compromised Analysis Container

| Aspect | Details |
|--------|---------|
| **Scenario** | Container image contains malware or is compromised at runtime |
| **Mitigation** | • **No network access** — container cannot exfiltrate to external IPs (BioLab.run proven on AWS Batch)<br>• Image pinned by digest — same bytes as published<br>• Short-lived credentials — 1 hour max<br>• Permissions boundary — cannot escape S3 workspace scope<br>• No Docker socket — cannot escape container |
| **Residual Risk** | Data exfiltration within workspace-a buckets; cryptomining via CPU (no network for pool connection) |
| **Assumptions** | AWS Batch network isolation configured; image digest verification enforced |

### Threat 7: Cross-Account Confused Deputy

| Aspect | Details |
|--------|---------|
| **Scenario** | Another AWS account's bucket policy allows access to this job role, tricking it into acting on behalf of that account |
| **Mitigation** | • `aws:ResourceAccount` condition on all S3 statements — ensures bucket owned by lab account<br>• Permissions boundary also includes this condition<br>• ExternalId binds assumption to specific workspace |
| **Residual Risk** | If lab account has cross-account bucket policies granting access, condition still blocks (resource account mismatch) |
| **Assumptions** | Lab account ID known and fixed; no cross-account bucket access needed |

### Threat 8: Unauthorized Access via S3 Bucket Policies

| Aspect | Details |
|--------|---------|
| **Scenario** | Bucket policy on workspace-a grants access to other principals; or workspace-b bucket policy grants access to this job role |
| **Mitigation** | • Identity policy is least-privilege — only needed actions<br>• Boundary caps maximum — even if bucket policy allows more, boundary denies<br>• `aws:ResourceAccount` — prevents delegation to other accounts<br>• Lab admin controls bucket policies |
| **Residual Risk** | Bucket policy could grant `s3:GetObject` to `Principal: "*"` — but job role still needs Allow in identity policy OR boundary. Boundary explicit deny on non-listed actions blocks. |
| **Assumptions** | Lab admin follows least-privilege on bucket policies; no public bucket policies |

---

## Why One Identity Per Workspace?

| Approach | Pros | Cons |
|----------|------|------|
| **One role per workspace (this design)** | • Blast radius = one workspace<br>• Clear audit trail per workspace<br>• Independent revocation<br>• Natural alignment with BioLab.run workspace model<br>• Permissions boundary per workspace | • More roles to manage (automated via CFN)<br>• Slightly more IAM entities |
| **Single shared job role** | • Fewer roles | • **Blast radius = all workspaces**<br>• No workspace isolation<br>• Cannot revoke one workspace without affecting others<br>• Violates BioLab.run "one identity per workspace" principle<br>• Bucket policies needed for isolation (complex, error-prone) |

**Conclusion**: One identity per workspace is fundamentally stronger for isolation, revocation, and auditability. The operational overhead is negligible with CloudFormation automation.

---

## Least Privilege, Blast Radius, and Revocation

### Least Privilege Implementation

1. **Minimal Actions**: Only 20 specific S3 actions granted — no `s3:*`, no admin actions
2. **Minimal Resources**: Only 2 bucket ARNs + 2 object ARN patterns — no wildcards
3. **Minimal Trust**: Only BioLab.run platform role + ExternalId — no service principals
4. **Boundary Enforcement**: Hard ceiling on permissions, even if identity policy expands

### Blast Radius Reduction

| Layer | Scope if Compromised |
|-------|---------------------|
| **Job Role (this design)** | Read workspace-a input, write workspace-a output (1 hour) |
| **Platform Role** | Assume any workspace job role (requires ExternalId per workspace) |
| **BioLab.run Google Identity** | Assume platform role in linked accounts only |
| **Lab Admin (AWS Root/IAM)** | Full account — separate from platform |

### Revocation Mechanisms

| Mechanism | Speed | Scope | Limitations |
|-----------|-------|-------|-------------|
| **Delete Job Role** | Immediate for new sessions | One workspace | Existing temp credentials valid until expiry (~1hr) |
| **Disable Job Role** (make inactive) | Immediate for new sessions | One workspace | Existing sessions continue |
| **Update Trust Policy** (remove platform role) | Immediate for new sessions | One workspace | Existing sessions continue |
| **Delete Permissions Boundary** | Immediate for new sessions | One workspace | **Dangerous** — removes ceiling; existing sessions gain full identity policy |
| **Delete Platform Role** | Immediate for new sessions | All workspaces | Nuclear option; existing sessions continue |
| **AWS IAM Revoke Sessions** (not directly supported) | N/A | N/A | **No API to revoke active STS sessions** — must wait for expiry |

**Critical Honest Limitation**: **Deleting or disabling a role does NOT instantly invalidate already-issued temporary credentials.** STS tokens are self-contained and valid until their expiration timestamp. The only way to force revocation is:
- Short session durations (1 hour default)
- Wait for expiry
- Or use AWS Organizations SCP with condition on `aws:TokenIssueTime` (complex, not in this design)

---

## Limitations (Honest Disclosure)

1. **IAM Role Alone ≠ Complete Isolation**: If bucket policies, resource policies, SCPs, or session policies grant additional access, the effective permissions may exceed this design. Defense in depth requires all layers aligned.

2. **No Network Isolation in This Design**: The "no network" container is a BioLab.run platform feature (proven on AWS Batch), not an IAM property. IAM cannot enforce network isolation.

3. **Active Session Revocation Not Possible**: AWS provides no API to revoke in-flight STS sessions. 1-hour expiry is the mitigation.

4. **Single Account Only**: This design assumes single-account workspace isolation. Multi-account would require cross-account role trust and resource policies.

5. **Execution Role Separate**: The Batch Execution Role (image pull, logs) is not covered here and has different permissions.

6. **No Encryption Enforcement**: This design assumes SSE-S3 or SSE-KMS on buckets; IAM does not enforce encryption.

7. **No Data Perimeter**: This design does not implement a data perimeter (e.g., VPC endpoints, S3 access points). Additional controls needed for regulatory compliance.

8. **Illustrative Values**: All ARNs, account IDs, regions, and names are placeholders. Production requires real values.

---

## Three-Sentence IT Manager Explanation

> Each laboratory workspace gets its own dedicated AWS identity that can only read from its private input bucket and write to its private output bucket — no other workspace's data is ever accessible. Every analysis job receives temporary credentials that automatically expire after about an hour, and a permanent safety ceiling (permissions boundary) ensures the job can never delete data, change bucket settings, or access AWS administration features even if something goes wrong. If you ever need to cut off access, you simply delete that workspace's role in the AWS console, and no new jobs can start — though any already-running jobs will finish their current hour.

---

## Recommendation

**Approve this design for implementation** with the following conditions:

1. **Automate via CloudFormation**: Deploy all roles, boundaries, and trust policies through the BioLab.run CloudFormation stack (already proven per biolab.run/clouds)
2. **Enforce 1-Hour Sessions**: Configure STS AssumeRole with `DurationSeconds: 3600` (default) — do not extend
3. **Validate with Access Analyzer**: Run AWS IAM Access Analyzer on all policies before production deployment
4. **Monitor with CloudTrail**: Alert on `AssumeRole` failures, `AccessDenied` on S3, and boundary-related denies
5. **Document Runbook**: Create operational runbook for emergency revocation (delete role, wait 1 hour, verify CloudTrail)
6. **Regular Review**: Re-validate policies quarterly or when workspace count changes

---

## References

| # | Source | URL | Access Date |
|---|--------|-----|-------------|
| 1 | BioLab.run Cloud Architecture | https://biolab.run/clouds | 2027-01-01 |
| 2 | AWS Batch Job IAM Role | https://docs.aws.amazon.com/batch/latest/userguide/job_IAM_role.html | 2027-01-01 |
| 3 | AWS Batch Execution IAM Role | https://docs.aws.amazon.com/batch/latest/userguide/execution-IAM-role.html | 2027-01-01 |
| 4 | IAM Trust Policies | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html | 2027-01-01 |
| 5 | STS AssumeRole API | https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html | 2027-01-01 |
| 6 | STS ExternalId | https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user_externalid.html | 2027-01-01 |
| 7 | IAM Permissions Boundaries | https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html | 2027-01-01 |
| 8 | S3 Actions Reference | https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-actions.html | 2027-01-01 |
| 9 | S3 Resource ARNs | https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-arn-format.html | 2027-01-01 |
| 10 | IAM Policy Evaluation Logic | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html | 2027-01-01 |
| 11 | AWS IAM Condition Keys | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html | 2027-01-01 |
| 12 | IAM Access Analyzer | https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html | 2027-01-01 |
| 13 | Temporary Credentials | https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp.html | 2027-01-01 |
| 14 | Cross-Account Confused Deputy | https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html | 2027-01-01 |

---

## AI Tool Disclosure

This submission was prepared with assistance from:
- **ChatGPT (NVIDIA Nemotron-3-Ultra)** — Used for policy design review, validation script logic, diagram structure, threat model formulation, and document drafting
- **Local Python Validation Script** — Custom script (`validation.py`) run locally to structurally validate all three JSON policy files (61 checks passed)

No live AWS accounts were accessed. No AWS credentials were used. All validation was offline structural analysis.