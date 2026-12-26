# V-WISE Makefile
# STATUS: UNTESTED (targets referencing live lab VMs or make on Windows were not executed end-to-end)

PYTHON ?= python3
VENV_PYTHON := $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo $(PYTHON))

.PHONY: check lint compile test pki-test diagrams secrets-scan no-tables validate

check: compile lint test no-tables secrets-scan

compile:
	$(VENV_PYTHON) -m compileall -q wids wifi-core pfsense radius pki docs/assets/src scripts

lint:
	$(VENV_PYTHON) -m ruff check --config wids/pyproject.toml wids wifi-core pfsense radius pki docs/assets/src scripts
	find . -name '*.sh' -not -path './.venv/*' -print0 | xargs -0 shellcheck

test:
	PYTHONPATH=wids/src $(VENV_PYTHON) -m pytest wids/tests pfsense/tests radius/tests wifi-core/tests pki/tests

pki-test:
	$(VENV_PYTHON) -m pytest pki/tests -v

diagrams:
	$(VENV_PYTHON) docs/assets/src/generate_diagrams.py

no-tables:
	$(VENV_PYTHON) scripts/check_repo.py --only-tables

secrets-scan:
	$(VENV_PYTHON) scripts/check_repo.py --only-secrets

validate:
	bash validation/run_all.sh
