.PHONY: test lint type-check install dev clean demo

install:
	pip install -r requirements.txt
	pip install -e .

dev:
	pip install -r requirements-dev.txt
	pip install -e .

test:
	python3 -m pytest tests/ -v --tb=short

coverage:
	python3 -m pytest tests/ -v --cov=ad_auditor --cov-report=term-missing

lint:
	ruff check src/ tests/

type-check:
	mypy src/ad_auditor/ --ignore-missing-imports

demo:
	ad-auditor demo -o ad_audit_report.html

clean:
	rm -rf build/ dist/ *.egg-info .pytest_cache .mypy_cache .ruff_cache
	find . -type d -name __pycache__ -exec rm -rf {} +
