IMAGE ?= voiceaudit:local
PY ?= python3
export PYTHONPATH := src

.PHONY: run run-local test test-verbose bench mutation validate pin-image check-submission clean help

help:  ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/'

run:  ## ONE COMMAND: build image (runs tests) and run the end-to-end demo; results in ./out
	docker build -t $(IMAGE) .
	mkdir -p out
	docker run --rm --user $$(id -u):$$(id -g) -v "$(CURDIR)/out:/app/out" $(IMAGE)

run-local:  ## same demo without Docker (needs Python 3.11-3.13, no packages)
	$(PY) -m voiceaudit demo --out out --workers 2

test:  ## full automated suite (unit, property, integration, concurrency, adversarial)
	$(PY) -m unittest discover -s tests -t .

test-verbose:
	$(PY) -m unittest discover -s tests -t . -v

validate:  ## validate policy and config files
	$(PY) -m voiceaudit validate-policies

bench:  ## benchmarks (several minutes); writes out/benchmarks.json
	mkdir -p out
	$(PY) -m voiceaudit bench --out out/benchmarks.json

mutation:  ## plant invariant-breaking bugs and check the tests catch them
	$(PY) scripts/mutation_smoke.py

check-submission:  ## SUBMISSION.md must stay within 800 words
	@$(PY) -c "import re,sys; n=len(re.findall(r'\\S+', open('SUBMISSION.md', encoding='utf-8').read())); print(f'SUBMISSION.md: {n} words (limit 800)'); sys.exit(n > 800)"

pin-image:  ## resolve and pin the base image digest in the Dockerfile
	scripts/pin_base_image.sh

clean:
	rm -rf out **/__pycache__
