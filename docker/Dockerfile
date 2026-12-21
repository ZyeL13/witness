# Locked sandbox environment for WITNESS docker mode.
# Maintainers build this from the base branch's dependencies; it must never
# be built from PR-controlled files. Add project dependencies here (pinned)
# so the locked environment matches base.
FROM python:3.12-slim

RUN pip install --no-cache-dir "pytest==9.2.0" "PyYAML==6.0.5"

# The runner is mounted read-only at /opt/witness_runner.py by the
# supervisor; the image only provides Python + pytest + project deps.
CMD ["python", "--version"]
