# Contributing

Contributions are welcome!

1. Fork the repository and create a feature branch.
2. Keep the zero-dependency rule: standard library only.
3. Add tests for new behaviour — the suite runs fully offline (`python -m pytest`).
4. Run the full test suite before opening a pull request.
5. Describe the change and its motivation in the PR.

## Code style

- Python 3.11+, type hints on public functions, dataclasses for data.
- Small modules with a single responsibility, matching the existing layout.
