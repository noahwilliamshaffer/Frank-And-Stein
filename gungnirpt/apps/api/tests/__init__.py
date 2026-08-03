"""GungnirPT API test suite.

Tests assume the docker-compose stack is up and reachable. The
conftest.py provides a transactional session fixture that rolls back
after each test so tests do not pollute each other.

Run via:
    docker compose exec api pytest -v

(c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
"""
