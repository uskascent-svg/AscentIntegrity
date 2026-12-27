# External custody checkpoint retention and verification

AscentIntegrity supports automated off-site checkpoint retention through an S3-compatible object store with **versioning and S3 Object Lock enabled**. The implementation uses COMPLIANCE retention: even the bucket owner cannot delete or shorten a retained object version before its retention deadline.

## Architecture

1. A scheduled retention job loads each evidence item's complete custody event chain.
2. It validates the local chain and signs a canonical checkpoint manifest with the configured Ed25519 private key.
3. It uploads the checkpoint to a deterministic key containing the evidence ID and chain head, using S3 Object Lock COMPLIANCE mode.
4. It records the object key, immutable version ID, SHA-256 receipt, chain head, retention deadline and delivery status in PostgreSQL.
5. A separate scheduled verification job fetches each exact object version, checks the downloaded bytes against the stored SHA-256 receipt, verifies the Ed25519 signature with the independently pinned public key, recomputes every event hash, and confirms the object version still has COMPLIANCE retention for at least the recorded deadline.
6. Failures are recorded in the database and audit log; both CLI jobs exit non-zero if any item fails so the scheduler can alert.

A checkpoint is created only when the chain head changes. Re-running the retention job is idempotent for an already recorded head. Retention does not append a custody event because doing so would make each checkpoint create a new head and an endless self-triggering sequence. Delivery and verification outcomes are instead written to the system audit log.

## Storage setup (AWS S3)

Create a dedicated bucket with Object Lock enabled at creation time. Example (choose a globally unique bucket name and your organization's region):

```bash
aws s3api create-bucket \\
  --bucket YOUR-UNIQUE-CHECKPOINT-BUCKET \\
  --region ap-south-1 \\
  --create-bucket-configuration LocationConstraint=ap-south-1 \\
  --object-lock-enabled-for-bucket

aws s3api put-object-lock-configuration \\
  --bucket YOUR-UNIQUE-CHECKPOINT-BUCKET \\
  --object-lock-configuration '{
    "ObjectLockEnabled": "Enabled",
    "Rule": {
      "DefaultRetention": {
        "Mode": "COMPLIANCE",
        "Days": 3650
      }
    }
  }'
```

Confirm bucket versioning and Object Lock:

```bash
aws s3api get-bucket-versioning --bucket YOUR-UNIQUE-CHECKPOINT-BUCKET
aws s3api get-object-lock-configuration --bucket YOUR-UNIQUE-CHECKPOINT-BUCKET
```

The application also sets explicit COMPLIANCE retention on each uploaded version. Use a dedicated bucket and a least-privilege IAM role. The runtime role needs s3:PutObject and s3:PutObjectRetention to upload versions with explicit retention headers, s3:GetObjectVersion to read/inspect exact versions, and s3:ListBucket scoped to the checkpoint prefix so missing keys return 404 rather than an ambiguous 403. Do not grant s3:DeleteObject, s3:DeleteObjectVersion, or governance-bypass permissions. Review the final IAM policy with the storage administrator.

S3-compatible providers must support the Object Lock APIs used here: PutObject with ObjectLockMode/RetainUntilDate, HeadObject, and GetObject. A generic object store without immutable retention is not an acceptable substitute.

## Application configuration

Configure these values in the backend runtime's secret/configuration store:

- CHECKPOINT_RETENTION_ENABLED=true
- CHECKPOINT_S3_BUCKET: dedicated Object Lock bucket.
- CHECKPOINT_S3_REGION: bucket region.
- CHECKPOINT_S3_ENDPOINT_URL: optional for compatible providers; leave empty for AWS.
- CHECKPOINT_S3_ACCESS_KEY_ID and CHECKPOINT_S3_SECRET_ACCESS_KEY: optional only when runtime IAM/workload identity is configured. Prefer workload identity over long-lived access keys.
- CHECKPOINT_S3_PREFIX: object key prefix.
- CHECKPOINT_RETENTION_DAYS: retention period in days (1–36500).
- CUSTODY_SIGNING_PRIVATE_KEY: base64-encoded 32-byte Ed25519 seed, stored only in a managed secret store.
- CUSTODY_SIGNING_PUBLIC_KEY: base64-encoded Ed25519 public key, distributed/pinned independently from the bucket and checkpoint payload.

The private and public keys must be a matching pair. The public key must be published to auditors using a separate trusted channel. Do not rely on the public key embedded in the checkpoint as a trust anchor. Keep historical public keys available after rotation. The current implementation loads a base64 seed into the process; a production KMS/HSM signing adapter and formal key rotation workflow remain hardening tasks.

## Schedule two independent jobs

Run from the backend directory with the production database and storage credentials.

Retention job (recommended hourly or daily):

```bash
python -m scripts.retain_custody_checkpoints
```

Verification job (recommended daily, separately scheduled):

```bash
python -m scripts.verify_retained_checkpoints
```

Configure these as separate cron jobs in the hosting platform, such as Render Cron Jobs, AWS EventBridge Scheduler, or Kubernetes CronJobs. Do not run them only from a developer laptop. The repository also includes `.github/workflows/checkpoint-retention.yml`, which runs both jobs every six hours and can be started manually with GitHub Actions. To enable it, create the GitHub environment `production-checkpoint-retention` and configure these environment secrets:

- `CHECKPOINT_AWS_ROLE_ARN`: AWS IAM role trusted for GitHub Actions OIDC from this repository and environment.
- `APP_SECRET_KEY`: production application secret (at least 32 characters).
- `CHECKPOINT_DATABASE_URL`: network-reachable production PostgreSQL connection string.
- `CUSTODY_SIGNING_PRIVATE_KEY`: base64 Ed25519 private seed.

Configure these environment variables:

- `APP_CORS_ORIGINS`: an explicit HTTPS origin accepted by production settings.
- `CHECKPOINT_S3_BUCKET`, `CHECKPOINT_S3_REGION`.
- `CUSTODY_SIGNING_PUBLIC_KEY`: matching base64 Ed25519 public key.
- Optional `CHECKPOINT_S3_PREFIX` and `CHECKPOINT_RETENTION_DAYS`.

The AWS role must have only the required Object Lock upload, version inspection, and version-read permissions. Restrict its OIDC trust policy to the exact GitHub repository and environment. The workflow runner must be able to reach the database; if PostgreSQL is private, use a properly secured self-hosted runner inside the private network or a hosting-platform cron job instead. Alert on non-zero exit codes and on records whose last_verified_at is older than the expected verification interval. Keep the verification scheduler and alerts outside the primary application's failure domain where possible.

The retention CLI reports per-evidence results. The verification CLI checks all registered retained object versions. Both commands exit with status 1 when any item fails, allowing a scheduler to detect and alert on failures.

## Recovery and incident response

- Preserve exact S3 object version IDs and independently pinned public keys.
- Successful verification confirms retained bytes, signature and event chain match the recorded checkpoint. It does not prove evidence truth, provenance, lawful acquisition, or admissibility.
- If verification fails, preserve the failing object version and logs, alert the security owner, and investigate database, object-store and key history.
- Test restore and offline verification from a separate account or workstation.
- COMPLIANCE retention is intentionally difficult to reverse. Confirm retention duration, legal hold, data residency, privacy, and regulatory requirements before enabling it on real evidence.
- Auditors should independently retain checkpoint objects and public-key fingerprints in a separately administered location.

## Operational limitations

This code provides scheduled CLI jobs and S3 Object Lock integration; it does not create the bucket, provision IAM, configure a hosting scheduler, deliver alerts, or prove a real cloud account is correctly configured. Those steps require deployment-specific credentials and operator approval. End-to-end acceptance requires uploading a test checkpoint to the target bucket, confirming the returned version and COMPLIANCE deadline, and verifying it from an independent environment.
