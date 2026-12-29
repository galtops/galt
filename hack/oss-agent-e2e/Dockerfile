# Clean-host Dockerized third-party OSS agent validator for Galt.
# Installs OpenCode (MIT open-source terminal coding agent) inside an isolated
# Debian Bookworm + Go 1.27 container so zero packages are installed on the host.
FROM golang:1.27-bookworm

ARG OPENCODE_VERSION=v2.6.7

RUN curl -fsSL "https://github.com/anomalyco/opencode/releases/download/${OPENCODE_VERSION}/opencode-linux-x64.tar.gz" \
    | tar -xz -C /usr/local/bin \
    && chmod 0755 /usr/local/bin/opencode \
    && useradd -m -u 1000 -s /bin/bash validator

USER validator
WORKDIR /home/validator
