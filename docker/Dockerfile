# Locked sandbox environment for WITNESS docker mode.
# Maintainers build this from the base branch's dependencies; it must never
# be built from PR-controlled files. Add project dependencies here (pinned)
# so the locked environment matches base.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

# git: the witness test suite builds fixture repos; projects whose
# tests shell out to git need it in the locked environment too.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir "pytest==9.2.0" "PyYAML==6.0.5"

# The runner is mounted read-only at /opt/witness_runner.py by the
# supervisor; the image only provides Python + pytest + project deps.
CMD ["python", "--version"]
