.PHONY: install run test lint clean demo

install:
	pip install -r requirements.txt
	pip install -e .

run:
	python -m nullbyte analyze sample_logs/ --no-geo

demo:
	python -m nullbyte analyze sample_logs/ --no-geo --format table

test:
	pytest tests/ -v --tb=short

test-cov:
	pytest tests/ -v --cov=nullbyte --cov-report=term-missing --cov-report=html

lint:
	python -m py_compile nullbyte/**/*.py nullbyte/*.py
	@echo "Syntax check passed."

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache htmlcov .coverage
	rm -f nullbyte.db

watch:
	python -m nullbyte watch sample_logs/auth.log

history:
	python -m nullbyte history

help:
	@echo "Nullbyte Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  install   - Install dependencies and package"
	@echo "  run       - Analyze sample_logs/"
	@echo "  demo      - Run demo with table output"
	@echo "  test      - Run test suite"
	@echo "  test-cov  - Run tests with coverage report"
	@echo "  lint      - Check Python syntax"
	@echo "  clean     - Remove build artifacts and DB"
	@echo "  watch     - Tail sample auth.log"
	@echo "  history   - Show scan history"
