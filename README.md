# AscentIntegrity

Cybersecurity-focused evidence integrity platform: secure evidence intake, SHA-256 verification, version records, audit events and optional EVM blockchain digest anchoring.

> **Integrity is not factual truth.** A matching hash means bytes match a previously recorded digest. It does not prove document contents are true, the author is genuine, collection was lawful, or evidence is admissible.

## Current implementation

- React + TypeScript + Vite dashboard with API-backed evidence upload, register and verification results.
- FastAPI REST API with development registration, password hashing, bearer tokens and role-aware audit access.
- PostgreSQL models and Alembic migrations for users, evidence, versions, audit events, blockchain anchors, custody history, external checkpoint receipts and signed integrity certificates.
- SHA-256 digest calculation at intake and re-hashing of private stored files during verification.
- Accepted chain-of-custody transfers: a current custodian requests transfer, the designated active recipient accepts or declines, and custody changes only on acceptance.
- Per-evidence append-only custody journal with sequence numbers, canonical event serialization, SHA-256 hash links and a chain-verification endpoint. Ingestion, transfer decisions, verification, anchoring and certificate issuance are journaled.
- Solidity `EvidenceAnchor` contract and Web3 JSON-RPC integration. Anchoring uses a transaction, waits for a receipt, then reads the contract back.
- Persistent Ed25519 integrity certificates: issuance re-hashes stored evidence, is idempotent per evidence digest, supports authenticated revocation, and has public signature/stored-byte verification. Blockchain is optional and its status is recorded separately.
- Optional scheduled S3-compatible Object Lock COMPLIANCE retention of signed custody checkpoints, gated behind explicit repository configuration; the local MVP does not need cloud credentials.
- Docker Compose local stack for PostgreSQL, FastAPI and the React frontend served by Nginx, plus backend, frontend, contract and container-build CI jobs.

This is a development scaffold, not a production-ready forensic platform. Review limitations below before using it with real evidence.

## Run locally

Requirements: Docker Compose v2. The default local stack uses PostgreSQL, FastAPI, React/Vite built into Nginx, and a private filesystem volume. No AWS account, cloud bucket, blockchain node, or external signing service is required.

1. Copy the example environment and set a unique local secret:
   ```bash
   cp .env.example .env
   ```
   Set `SECRET_KEY` to a random value of at least 32 characters. Keep `ALLOW_DEV_REGISTRATION=true` only for local development.
2. Start the complete stack:
   ```bash
   docker compose up --build
   ```
3. Open:
   - Web application: http://localhost:8080
   - API documentation: http://localhost:8000/docs
   - API health: http://localhost:8000/health
4. Register a local analyst using `POST /api/v1/auth/register` in the API docs, then sign in through the web UI.

The API container applies Alembic migrations before starting. PostgreSQL data is persisted in the `ascent_pgdata` volume and evidence bytes in the `ascent_evidence` volume. Stop with `docker compose down`; use `docker compose down -v` only when you intentionally want to delete the local database volume.

### Optional local certificate signing

Ed25519 integrity certificates are independent of blockchain and AWS. To enable certificate issuance, generate a development key outside source control:

```bash
openssl genpkey -algorithm Ed25519 -out certificate-signing-key.pem
python -c "from pathlib import Path; print(Path('certificate-signing-key.pem').read_text().replace(chr(10), r'\n'))"
```

Copy the printed PEM value into `CERTIFICATE_SIGNING_PRIVATE_KEY` in your local `.env` file. Keep the key private and back it up securely. The certificate includes the public key so its signature can be verified; independently trusting the issuer identity still requires pinning that public key through a separate trusted channel.

For manual development without Docker, start PostgreSQL with `docker compose up -d db`, then follow the backend and frontend commands below.

1. Clone the repository and create the environment file:
   ```bash
   cp .env.example .env
   ```
   Replace the database password and `SECRET_KEY` with private values.
2. Start PostgreSQL:
   ```bash
   docker compose up -d db
   ```
3. Install and start the API:
   ```bash
   cd backend
   python -m venv .venv
   # Windows: .venv\\Scripts\\activate
   # macOS/Linux: source .venv/bin/activate
   pip install -e ".[dev]"
   alembic upgrade head
   uvicorn app.main:app --reload
   ```
4. In a second terminal, start the web UI:
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
5. Open http://localhost:5173 for the UI and http://127.0.0.1:8000/docs for API documentation.
6. Create a development account using `POST /api/v1/auth/register` in the API docs, then sign in in the UI.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | API liveness |
| POST | `/api/v1/auth/register` | Development-only account creation |
| POST | `/api/v1/auth/token` | Issue bearer token |
| GET | `/api/v1/auth/me` | Current authenticated user |
| POST | `/api/v1/evidence` | Upload evidence; calculate SHA-256 |
| GET | `/api/v1/evidence` | List evidence records |
| GET | `/api/v1/evidence/{id}` | Read evidence metadata |
| POST | `/api/v1/evidence/{id}/verify` | Re-hash stored object and check configured anchor |
| POST | `/api/v1/evidence/{id}/anchor` | Submit digest to configured blockchain contract |
| POST | `/api/v1/evidence/{id}/certificate` | Issue a persistent Ed25519 certificate after local stored-byte verification |
| GET | `/api/v1/evidence/{id}/certificate` | Retrieve the certificate for the evidence digest |
| GET | `/api/v1/public/certificates/{certificate_id}` | Retrieve public certificate and signature data |
| POST | `/api/v1/public/certificates/{certificate_id}/verify` | Verify signature, stored evidence and optional uploaded file |
| POST | `/api/v1/certificates/{certificate_id}/revoke` | Revoke a certificate with an authenticated audit and custody event |
| GET | `/api/v1/custody/transfers/incoming` | List pending transfers awaiting the authenticated user |
| POST | `/api/v1/evidence/{id}/custody/transfers` | Request custody transfer to an active user |
| POST | `/api/v1/evidence/{id}/custody/transfers/{transfer_id}/accept` | Recipient accepts and becomes current custodian |
| POST | `/api/v1/evidence/{id}/custody/transfers/{transfer_id}/decline` | Recipient declines; current custody is unchanged |
| GET | `/api/v1/evidence/{id}/custody` | Read custody history and current chain-integrity result |
| GET | `/api/v1/evidence/{id}/custody/export` | Export an Ed25519-signed, independently verifiable custody checkpoint |
| POST | `/api/v1/evidence/{id}/custody/verify` | Recompute and verify the custody hash chain |
| GET | `/api/v1/audit` | List audit events for analysts/admins |

## Optional local blockchain setup

The contract lives in `contracts/contracts/EvidenceAnchor.sol`. Run a local node and deploy the contract using Hardhat before enabling anchoring. The API expects all three blockchain settings in `.env`:

- `BLOCKCHAIN_RPC_URL`: local JSON-RPC endpoint, usually `http://127.0.0.1:8545`.
- `BLOCKCHAIN_CONTRACT_ADDRESS`: deployed contract address.
- `BLOCKCHAIN_PRIVATE_KEY`: development-only funded signer key. Never use a real wallet key in source control or production env files.

Contract project commands:

```bash
cd contracts
npm install
npx hardhat compile
npx hardhat test
```

Run a local node with `npx hardhat node`. Deploy the contract to that local network with a Hardhat deployment script before using `POST /api/v1/evidence/{id}/anchor`. The contract stores digests and opaque IDs only; do not put personal data or evidence contents on-chain.

## Signed custody checkpoints

Set `CUSTODY_SIGNING_PRIVATE_KEY` to a base64-encoded 32-byte Ed25519 private seed supplied by a secret manager. Never commit the real key. The export endpoint returns the signed manifest, key ID, and public key. The public key in the envelope is for discovery only: obtain and pin the trusted public key through a separate channel.

Save the API response as `checkpoint.json`, then verify it offline from the `backend/` directory:

```bash
python -m scripts.verify_custody_checkpoint checkpoint.json --trusted-public-key BASE64_PUBLIC_KEY
```

The verifier checks the Ed25519 signature, pinned key identity, event sequence, previous-hash links, each event hash, and the manifest head hash.

## Automated external checkpoint retention

See [External checkpoint retention and verification](docs/EXTERNAL_CHECKPOINT_RETENTION.md) for S3 Object Lock bucket setup, IAM requirements, application configuration, and scheduler setup. Run from the backend directory:

```bash
python -m scripts.retain_custody_checkpoints
python -m scripts.verify_retained_checkpoints
```

Schedule retention and verification separately. Both commands return a non-zero exit code when any evidence item fails. The application does not provision the cloud bucket, IAM role, scheduler, or alerting; those deployment steps must be completed and tested in the target account.

## Security and known limitations

- Development registration must be disabled outside local development.
- Evidence access is current-custodian-scoped: users can list and access evidence currently assigned to them; administrators can access records across users. Audit events are visible to their actor, while administrators can review all events. Case-level team memberships and delegated custody roles are not implemented yet. This is an initial ownership boundary, not a complete multi-tenant authorization model.
- Local filesystem storage is not immutable storage. Use private versioned object storage/object lock and independent backups in production.
- The custody hash chain detects partial record edits, reordering and missing events. The signed checkpoint endpoint exports a complete Ed25519-signed snapshot; verifiers must pin its public key through an independent trusted channel. A database administrator able to rewrite the complete chain before checkpointing can recompute hashes; the retention worker can copy checkpoints to an S3 Object Lock COMPLIANCE bucket, but the target bucket, workload identity, independent public-key distribution, scheduler, and alerting still require deployment configuration and acceptance testing.
- The custody transfer workflow is a first release: organizational case membership, delegated roles, multi-party approvals, transfer expiry and notification delivery are not yet implemented.
- JWT signing secret and blockchain signer are development settings; production requires managed secrets, OIDC/MFA, key rotation and least privilege.
- File upload scanning, isolated parser workers, rate limiting, managed signing-key lifecycle/rotation, case-level membership, and multi-party custody approval remain future work. Automated off-site checkpoint retention is implemented as scheduled S3 Object Lock jobs; actual production configuration, alerting, and independent recovery testing remain deployment tasks.
- Blockchain outage, missing configuration or read-back errors must remain incomplete/unavailable—not be represented as verified.
- A blockchain anchor confirms a digest was recorded on that chain. It does not independently prove who originally created a document or whether the document's claims are true.

## Test and CI

Backend tests: `cd backend && pytest -q`. Contract tests: `cd contracts && npm test`. CI is configured in `.github/workflows/ci.yml`. A green build is necessary but does not replace a security review or end-to-end tamper testing.

## Zero-cost local deployment (persistent)

The supported no-subscription deployment is the local Docker Compose stack. It does not require Render, a managed database, paid APIs, cloud credits, or a paid domain. The computer running Docker is the server; the application is available at `http://localhost:8080`. This is not a 24/7 public cloud service.

1. Copy `.env.example` to `.env`.
2. Generate a unique application secret locally:
   ```powershell
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
   Put the value in `SECRET_KEY`. For a brand-new database volume, also generate a random hex password and set `POSTGRES_PASSWORD` and the password portion of `DATABASE_URL` to that same value. **If you already have an initialized `ascent_pgdata` volume, do not change its database password casually**: PostgreSQL keeps the original password inside the volume, and changing only `.env` will break the API connection. The Compose default `change-me` preserves compatibility with the original local configuration; change it only for a fresh volume or after deliberately changing the PostgreSQL role password. Do not commit `.env`.
3. Start the stack:
   ```powershell
   docker compose up --build -d
   docker compose ps
   ```
4. Open `http://localhost:8080`. API health is `http://localhost:8080/health`; API documentation is `http://localhost:8080/docs`.
5. Register the first local analyst through the application registration flow. Development registration is enabled only for this loopback-bound local setup.

The API and PostgreSQL ports are not published to the host. Nginx proxies browser API requests to FastAPI over the private Compose network. PostgreSQL data persists in `ascent_pgdata`; evidence files persist in `ascent_evidence`. A normal restart or `docker compose down` does not remove these volumes. Never use `docker compose down -v` unless you intentionally want to erase the database and evidence.

### Backups

Run the PowerShell backup script from the repository root:

```powershell
.\ops\backup.ps1
```

Optionally write backups directly to a separate drive:

```powershell
.\ops\backup.ps1 -BackupDirectory "E:\AscentIntegrity-Backups"
```

The script creates a PostgreSQL custom-format dump and a compressed archive of the evidence volume. Store a copy on a separate encrypted drive and periodically test restoring both together. A backup stored only on the same computer is not disaster recovery.

### Public demo boundary

A free temporary tunnel can expose the local web service for a demonstration, but it depends on the computer, internet connection and tunnel process remaining online. The tunnel URL is not a permanent hosting address and must not be used for confidential evidence. Do not expose this development-registration configuration to the public internet. For sensitive evidence, use the loopback-only local deployment.

### Why Render is not the zero-cost persistence target

The Render Blueprint is retained as a historical/optional configuration, not the supported zero-cost deployment. Free managed database and ephemeral filesystem policies do not provide the durable evidence-storage guarantee required by this project. Do not deploy real evidence to an ephemeral filesystem.
