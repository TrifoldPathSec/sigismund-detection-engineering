PY ?= .venv/bin/python

.PHONY: setup validate test build check all
setup:
	python3 -m venv .venv && $(PY) -m pip install -r requirements.txt
validate:
	$(PY) -m sigismund validate
test:
	$(PY) -m pytest
build:
	$(PY) -m sigismund build
check:
	$(PY) -m sigismund check
all: validate test build
