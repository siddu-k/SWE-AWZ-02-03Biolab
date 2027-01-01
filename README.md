# SWE-AWZ-02-03: Least-Privilege Access Design for AWS Batch Job Role

**BioLab.run Software Engineering Internship Assignment**  
**Submission Package**  
**Generated:** 2027-01-01

---

## Project Overview

This project implements a complete least-privilege IAM architecture for a BioLab.run workspace job role that accesses only the S3 buckets belonging to a single workspace (`workspace-a`). The design satisfies all requirements of assignment SWE-AWZ-02-03.

### Key Design Principles

- **One identity per workspace** — Each workspace gets its own dedicated IAM role
- **Least privilege** — Only 20 specific S3 actions on 2 explicit bucket ARNs
- **Permissions boundary** — Hard ceiling on maximum permissions
- **Short-lived credentials** — STS AssumeRole with ~1 hour session duration
- **ExternalId trust condition** — Prevents confused deputy attacks
- **Admin revocation** — One-step access termination via role deletion

---

## Project Structure

```
SWE-AWZ-02-03/
├── trust-policy.json          # Trust policy for workspace job role
├── permissions-policy.json    # Identity policy (least-privilege S3 access)
├── permissions-boundary.json  # Permissions boundary (max permission ceiling)
├── validation.py              # Python structural validation script
├── trust-diagram.mmd          # Mermaid source for trust architecture diagram
├── trust-diagram.png          # Rendered diagram (PNG)
├── decision-note.md           # Decision note (Markdown source)
├── decision-note.pdf          # Decision note (PDF, ~6 pages)
├── sources.md                 # Official documentation references
└── README.md                  # This file
```

---

## Policy Files

### trust-policy.json
Defines who can assume the workspace job role.
- **Principal**: `BioLabRunPlatformRole` (BioLab.run's platform connection role)
- **Action**: `sts:AssumeRole`
- **Conditions**: 
  - `sts:ExternalId` = `biolab-workspace-a` (workspace-specific)
  - `aws:PrincipalArn` matches platform role ARN

### permissions-policy.json
Least-privilege identity policy attached to the job role.
- **Bucket-level actions** (on both buckets): ListBucket, ListBucketVersions, GetBucketLocation, GetBucketVersioning
- **Object-level read** (input bucket): GetObject, GetObjectVersion, GetObjectVersionTagging, GetObjectTagging, GetObjectRetention, GetObjectLegalHold
- **Object-level write** (output bucket): PutObject, PutObjectTagging, PutObjectRetention, PutObjectLegalHold, AbortMultipartUpload, ListMultipartUploadParts
- **Multipart upload management** (output bucket): CreateMultipartUpload, UploadPart, CompleteMultipartUpload, AbortMultipartUpload
- **All statements**: Condition `aws:ResourceAccount` = `123456789012`

### permissions-boundary.json
Permissions boundary that caps maximum permissions.
- **Allow statement**: Same actions/resources as identity policy
- **Deny statement**: `NotAction` deny on all non-S3 actions (except `sts:AssumeRole`), Resource `*`
- **Purpose**: Defense in depth — explicit deny overrides any future accidental Allow

---

## Validation Script

### validation.py
Python script that structurally validates all three policy files.

**Run it with:**
```bash
python validation.py
```

**Checks performed (61 total):**
- JSON syntax validity
- Policy version (`2012-10-17`)
- Statement structure (Sid, Effect, Action/NotAction, Resource)
- Trust principal correctness
- Trust conditions (ExternalId, ArnLike)
- Bucket resource ARNs (exact match: 2 buckets)
- Object resource ARN patterns (exact match: 2 patterns)
- No cross-workspace bucket references
- No dangerous actions (DeleteObject, PutBucketPolicy, admin actions, etc.)
- No administrative actions (IAM, EC2, Batch)
- All 20 expected S3 actions present
- `aws:ResourceAccount` condition on all statements
- Permissions boundary allow scope matches identity policy
- Permissions boundary deny logic (NotAction + Resource:*)
- Cross-file consistency (identity policy resources ⊆ boundary resources)

**Output:** PASS/FAIL for each check with details. Exit code 0 on success, 1 on failure.

**Important:** This script performs **structural validation only**. It does not connect to AWS or prove actual authorization. For production validation, use:
- AWS IAM Access Analyzer
- AWS IAM Policy Simulator
- AWS CLI `aws iam validate-policy`

---

## Trust Architecture Diagram

### trust-diagram.mmd
Mermaid source file for the trust and permission flow diagram. Render with:
```bash
npx -y @mermaid-js/mermaid-cli -i trust-diagram.mmd -o trust-diagram.png --size 1600 -b white
```

### trust-diagram.png
Rendered diagram showing:
- BioLab.run platform (Google identity) → Platform Role → Workspace Job Role
- Permissions boundary capping job role
- AWS Batch job (ECS task) assuming job role
- Authorized access to workspace-a input/output buckets (solid green)
- Denied access to workspace-b/c buckets, delete operations, admin actions (dashed red)
- Lab administrator revocation paths

---

## Decision Note

### decision-note.pdf (~6 pages)
Professional documentation containing:
- Executive summary
- Context (BioLab.run architecture)
- Assumptions
- Architecture diagrams
- Trust relationship design
- IAM policies with action justification tables
- Permissions comparison table (10 allowed, 10 refused actions)
- Validation results
- Threat model (8 threats with mitigations)
- Why one identity per workspace
- Least privilege, blast radius, revocation analysis
- Honest limitations
- Three-sentence IT manager explanation
- Recommendations
- References (18 official AWS docs)
- AI tool disclosure

### decision-note.md
Markdown source for the decision note.

---

## Sources

### sources.md
Complete list of official AWS documentation references with URLs and access dates.

---

## Illustrative Values (Must Replace for Production)

| Placeholder | Example Value | Production Replacement |
|-------------|---------------|------------------------|
| Account ID | `123456789012` | Laboratory's AWS account ID |
| Region | `us-east-1` | Laboratory's chosen region |
| Workspace ID | `workspace-a` | Actual workspace identifier |
| Input Bucket | `biolab-workspace-a-input` | Laboratory-owned bucket name |
| Output Bucket | `biolab-workspace-a-output` | Laboratory-owned bucket name |
| Job Role Name | `BioLabWorkspaceAJobRole` | Laboratory's naming convention |
| Platform Role | `BioLabRunPlatformRole` | Created by BioLab.run CloudFormation |
| ExternalId | `biolab-workspace-a` | Workspace-specific value |

---

## No Live Cloud Resources Accessed

**This is a paper architecture and security design exercise.** No AWS API calls were made. No AWS credentials were used. No CloudFormation stacks were deployed. All validation was performed offline using the local Python script.

---

## How to Validate

```bash
# 1. Run structural validation
python validation.py

# 2. (Optional) Re-render diagram if mermaid-cli available
npx -y @mermaid-js/mermaid-cli -i trust-diagram.mmd -o trust-diagram.png --size 1600 -b white

# 3. (Optional) Regenerate PDF from markdown
python md_to_pdf.py
```

---

## Submission Checklist

- [x] `trust-policy.json` — Trust policy with ExternalId and ArnLike conditions
- [x] `permissions-policy.json` — Least-privilege S3 permissions (20 actions, 2 buckets)
- [x] `permissions-boundary.json` — Boundary with Allow + explicit Deny (NotAction)
- [x] `validation.py` — 61 structural checks, all passing
- [x] `trust-diagram.mmd` — Mermaid source
- [x] `trust-diagram.png` — Rendered diagram
- [x] `decision-note.pdf` — ~6 pages, professional layout
- [x] `decision-note.md` — Markdown source
- [x] `sources.md` — 18 official AWS doc references
- [x] `README.md` — This file
- [x] `SWE-AWZ-02-03-Submission.zip` — Complete archive

---

## AI Tool Disclosure

This submission was prepared with assistance from:
- **ChatGPT (NVIDIA Nemotron-3-Ultra)** — Policy design review, validation script logic, diagram structure, threat model formulation, document drafting
- **Local Python Validation Script** — Custom script (`validation.py`) run locally (61 checks passed)

**No live AWS accounts were accessed. No AWS credentials were used.**

---

## License

This submission is for the BioLab.run Software Engineering Internship evaluation only.