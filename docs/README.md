# AscentIntegrity documentation index

The root [README](../README.md) is the primary project overview, local setup guide, API summary and limitations statement.

## Architecture and verification

- [Security architecture](SECURITY_ARCHITECTURE.md) — trust boundaries, identity, evidence storage and security controls.
- [Checkpoint verification](CHECKPOINT_VERIFICATION.md) — offline verification of signed custody checkpoints.
- [CI validation](CI_VALIDATION.md) — automated validation jobs and what they do and do not prove.

## Deployment and retention

- [Free deployment](FREE_DEPLOYMENT.md) — demonstration deployment notes and constraints.
- [External checkpoint retention](EXTERNAL_CHECKPOINT_RETENTION.md) — S3 Object Lock configuration, IAM requirements, scheduled retention and verification.

## Important interpretation

A matching SHA-256 digest establishes byte equality with a recorded digest. A valid signature establishes that a corresponding private key signed the signed data. Neither alone proves factual truth, lawful collection, identity, admissibility or an unbroken chain before the first trusted checkpoint.

Optional blockchain anchoring and external retention depend on deployment configuration. Do not describe them as active unless the target environment has been configured and independently tested.

## Maintenance

Update the relevant guide whenever authentication, authorization, evidence storage, custody transitions, signing formats, API routes, environment variables, migrations or deployment requirements change. Keep development-only behavior and production deployment gates explicit.
