# Contributing Guide

1. **Language Policy**: All code, identifiers, docstrings, inline comments, tests, and documentation must be written in English.
2. **Architecture**: Respect Clean Architecture boundaries (`domain/` -> `application/` -> `infrastructure/` -> `presentation/`).
3. **Security**: Never log private keys, OCIDs in full, or bot tokens. Never write decrypted `.pem` files to disk.
4. **Quality Gates**: Before opening a pull request, ensure all checks pass:
   ```bash
   pytest -v
   ruff check src tests
   mypy src
   bandit -r src
   ```
