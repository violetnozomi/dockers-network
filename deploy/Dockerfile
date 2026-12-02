# scripts/cluster_lab.py build constructs a small context from freshly built native binaries and source.
FROM python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
COPY controlplane/ controlplane/
COPY task_probe.py /app/task_probe.py
COPY kubectl sandbox-net path-observer /usr/local/bin/
USER 65532:65532
