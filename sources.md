# Sources and References

**Assignment:** SWE-AWZ-02-03  
**Date:** 2027-01-01  
**Project:** BioLab.run Least-Privilege Access Design

---

## Primary Sources (Official AWS Documentation)

### BioLab.run Platform Documentation
1. **BioLab.run Cloud Architecture**  
   URL: https://biolab.run/clouds  
   Accessed: 2027-01-01  
   Sections referenced: Security, AWS Architecture, Identity Model, Workspace Isolation, Proven vs. Planned Features

### AWS Batch
2. **AWS Batch Job IAM Role**  
   URL: https://docs.aws.amazon.com/batch/latest/userguide/job_IAM_role.html  
   Accessed: 2027-01-01  
   Purpose: Distinguishes job role (container workload) from execution role (infrastructure)

3. **AWS Batch Execution IAM Role**  
   URL: https://docs.aws.amazon.com/batch/latest/userguide/execution-IAM-role.html  
   Accessed: 2027-01-01  
   Purpose: Confirms separate role for image pull, logs, ECR access

### IAM Trust Policies & Principals
4. **IAM Policy Element: Principal**  
   URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html  
   Accessed: 2027-01-01  
   Purpose: Correct principal specification for cross-account/service trust

5. **IAM Trust Policy Examples**  
   URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_aws_trust.html  
   Accessed: 2027-01-01  
   Purpose: Trust policy structure and conditions

### STS & Temporary Credentials
6. **STS AssumeRole API**  
   URL: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html  
   Accessed: 2027-01-01  
   Purpose: AssumeRole parameters, ExternalId, DurationSeconds, session tokens

7. **Using ExternalId for Third-Party Access**  
   URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user_externalid.html  
   Accessed: 2027-01-01  
   Purpose: Confused deputy prevention, ExternalId requirement

8. **Temporary Security Credentials**  
   URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp.html  
   Accessed: 2027-01-01  
   Purpose: Session duration, credential expiration, revocation limitations

### Permissions Boundaries
9. **IAM Permissions Boundaries**  
   URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html  
   Accessed: 2027-01-01  
   Purpose: Boundary mechanics, effective permissions calculation, does not grant permissions

### S3 Permissions & ARNs
10. **Amazon S3 Actions Reference**  
    URL: https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-actions.html  
    Accessed: 2027-01-01  
    Purpose: Complete list of S3 actions, bucket-level vs object-level

11. **Amazon S3 ARN Format**  
    URL: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-arn-format.html  
    Accessed: 2027-01-01  
    Purpose: Correct ARN formats for buckets (`arn:aws:s3:::bucket`) and objects (`arn:aws:s3:::bucket/*`)

12. **S3 Multipart Upload API**  
    URL: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html  
    Accessed: 2027-01-01  
    Purpose: Required actions for multipart upload (CreateMultipartUpload, UploadPart, CompleteMultipartUpload, AbortMultipartUpload)

### IAM Policy Evaluation & Condition Keys
13. **IAM Policy Evaluation Logic**  
    URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html  
    Accessed: 2027-01-01  
    Purpose: Implicit deny vs explicit deny, policy evaluation order, boundary interaction

14. **IAM Condition Keys**  
    URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html  
    Accessed: 2027-01-01  
    Purpose: `aws:ResourceAccount`, `sts:ExternalId`, `aws:PrincipalArn` condition keys

15. **AWS Global Condition Keys**  
    URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-global  
    Accessed: 2027-01-01  
    Purpose: Global condition keys available to all services

### Security & Best Practices
16. **Cross-Account Confused Deputy Prevention**  
    URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html  
    Accessed: 2027-01-01  
    Purpose: ExternalId usage, resource account conditions

17. **IAM Access Analyzer**  
    URL: https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html  
    Accessed: 2027-01-01  
    Purpose: Policy validation, finding over-permissive policies

18. **AWS Well-Architected Security Pillar**  
    URL: https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html  
    Accessed: 2027-01-01  
    Purpose: Least privilege, blast radius reduction, defense in depth

### ECS Task IAM Roles (for context)
19. **Amazon ECS Task IAM Roles**  
    URL: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html  
    Accessed: 2027-01-01  
    Purpose: Confirms `ecs-tasks.amazonaws.com` is for ECS task role, not Batch job role

---

## Supporting Sources

### Open Source Tools (Referenced for Validation)
20. **Parliament - IAM Policy Linter**  
    URL: https://github.com/duo-labs/parliament  
    Accessed: 2027-01-01 (referenced, not used)  
    Purpose: Static analysis of IAM policies

21. **Policy Sentry - Least Privilege Policy Generator**  
    URL: https://github.com/salesforce/policy_sentry  
    Accessed: 2027-01-01 (referenced, not used)  
    Purpose: Generate least-privilege policies from required actions

---

## AI Tool Disclosure

This submission was prepared with assistance from:
- **ChatGPT (NVIDIA Nemotron-3-Ultra)** — Used for policy design review, validation script logic, diagram structure, threat model formulation, and document drafting
- **Local Python Validation Script** (`validation.py`) — Custom script run locally to structurally validate all three JSON policy files (61 checks passed)

**No live AWS accounts were accessed. No AWS credentials were used. All validation was offline structural analysis.**