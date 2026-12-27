# CI validation matrix

The repository CI workflow validates three independent layers:

- **Backend:** install the API package, apply all Alembic migrations against PostgreSQL 16, and run pytest.
- **Frontend:** install the pinned Node dependencies and run the production Vite build.
- **Contracts:** install optional native dependencies and run the Hardhat contract test suite.

For the custody checkpoint feature, backend tests cover event-chain persistence, Ed25519 signing, pinned-key verification, event-hash recomputation, and tamper rejection. A green CI run does not replace operational validation of secret-manager configuration, independent public-key distribution, immutable checkpoint retention, or production deployment.
