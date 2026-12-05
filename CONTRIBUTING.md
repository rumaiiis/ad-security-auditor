# Contributing

Contributions welcome. Please follow these guidelines:

1. Fork the repo and create a feature branch
2. Write tests for new functionality
3. Run `make test` and `make lint` before submitting
4. Keep PRs focused on a single change
5. Use clear commit messages

## Development setup

```bash
git clone https://github.com/rumaiiis/ad-security-auditor.git
cd ad-security-auditor
pip install -r requirements-dev.txt
pip install -e .
make test
```

## Adding new checks

1. Create a new module in `src/ad_auditor/checks/`
2. Follow the pattern in existing check modules:
   - Accept AD objects as input
   - Return `List[Finding]`
   - Include CIS reference and MITRE ATT&CK mapping where applicable
3. Register the check in `auditor.py`
4. Add synthetic data in `demo.py`
5. Add tests in `tests/`
