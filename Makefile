# The make contract (see AGENTS.md). The CLI reads B2_* settings from the environment or
# a local .env file. Real-B2 targets write only under create-sample/<repo>/<NONCE>/.
REPO := b2-object-lock-incident-evidence
INCIDENT := INC-20261201-robot-07
PREFIX = create-sample/$(REPO)/$(NONCE)/
CLI := uv run --frozen incident-evidence

.PHONY: setup test unit demo audit report cleanup examples

setup:
	uv sync --frozen

# Unit tests, plus the real-B2 test when B2 credentials are set (it waits about 2 minutes
# for the governance retention to expire, then deletes what it wrote).
test:
	@echo "Running unit tests, then the real-B2 test if B2 credentials are set: about 2.5 minutes," >&2
	@echo "including a 2-minute wait for the governance retention to expire before cleanup." >&2
	NONCE='$(NONCE)' uv run --frozen pytest -q

unit:
	uv run --frozen pytest -q -m "not b2"

demo:
	$(CLI) demo $(if $(NONCE),--nonce '$(NONCE)')

report: _need-nonce
	$(CLI) report --prefix '$(PREFIX)' --incident $(INCIDENT)

# Delayed second pass: once access logs are delivered, the report must list the demo's reads.
# While reads are still pending the CLI exits 75, which make reports as a failed target.
audit: _need-nonce
	$(CLI) audit --prefix '$(PREFIX)' --incident $(INCIDENT)

cleanup: _need-nonce
	$(CLI) cleanup --prefix '$(PREFIX)' $(if $(WAIT),--wait)

examples:
	uv run --frozen python scripts/make_examples.py

_need-nonce:
	@test -n '$(NONCE)' || { echo "set NONCE=<the nonce printed by make demo>" >&2; exit 2; }
