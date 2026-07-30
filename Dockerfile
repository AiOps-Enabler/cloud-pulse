# Minimal runtime for the cloud-pulse daemon.
FROM python:3.12-slim

# Non-root by default: this agent needs no privileges beyond outbound HTTPS.
RUN useradd --create-home --uid 10001 pulse

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agent.py config.yml ./
COPY pulse ./pulse

# Mount points: state/ holds the baseline and the private detail file,
# exchange/ is the shared fleet directory.
RUN mkdir -p /app/state /app/exchange && chown -R pulse:pulse /app
USER pulse

# The daemon reports its own health through result.json; a cycle that cannot
# reach its source writes outcome=failure rather than exiting silently.
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
  CMD python -c "import json,sys,pathlib; p=pathlib.Path('/app/result.json'); \
sys.exit(0 if p.exists() and json.loads(p.read_text())['outcome']=='success' else 1)"

ENTRYPOINT ["python", "agent.py"]
CMD ["--source", "azure", "--interval", "30"]
