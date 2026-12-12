# AgentCore Runtime requires linux/arm64:  docker buildx build --platform linux/arm64 -t vibecheck .
FROM --platform=linux/arm64 python:3.13-slim

ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.77.0

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl \
    libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
 && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz" \
    | tar -xz -C /usr/local/bin trivy \
 && apt-get purge -y curl && apt-get autoremove -y

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[agent,agentcore,pdf]" semgrep

# Run as non-root; scanned code is never executed, only read.
RUN useradd --create-home app
USER app
ENV VIBECHECK_CONFIG=/app/vibecheck.yaml
COPY --chown=app deploy/vibecheck.yaml /app/vibecheck.yaml

EXPOSE 8080
CMD ["python", "-m", "vibecheck.entrypoints.agentcore"]
