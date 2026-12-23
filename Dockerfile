# syntax=docker/dockerfile:1
# Hayabusa GUI as a Linux container (amd64 and arm64): the web server, the web UI, the pinned Hayabusa for Linux, its
# rules, the community packs, and Chromium for the PDF report. Usage: docs/docker.md

FROM --platform=$BUILDPLATFORM node:24-trixie-slim AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npx svelte-check --tsconfig ./tsconfig.json --fail-on-warnings && npx vite build

FROM rust:1-trixie AS server
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target,id=hayabusa-gui-target-$TARGETARCH \
    cargo build --release --locked -p soc-server && cp target/release/soc-server /soc-server

FROM debian:trixie-slim AS hayabusa
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip && rm -rf /var/lib/apt/lists/*
COPY docker/fetch-hayabusa.sh /
# a checkout made on Windows may have CRLF line ends
RUN sed -i 's/\r$//' /fetch-hayabusa.sh && sh /fetch-hayabusa.sh "$TARGETARCH" /hayabusa
COPY rules/soc-tool/ /hayabusa/soc-tool-rules/

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates chromium fonts-dejavu-core fonts-noto-core \
 && rm -rf /var/lib/apt/lists/*
COPY --from=hayabusa /hayabusa /opt/hayabusa-gui/hayabusa
COPY --from=web /src/frontend/dist /opt/hayabusa-gui/web
COPY --from=server /soc-server /usr/local/bin/soc-server
COPY rules/packs/ /rules/packs/
COPY LICENSE /opt/hayabusa-gui/licenses/hayabusa-gui-LICENSE-AGPL-3.0.txt
COPY crates/core/assets/sigma-mapping/LICENSE /opt/hayabusa-gui/licenses/sigma-to-hayabusa-converter-GPL-3.0.txt
COPY docker/entrypoint.sh /usr/local/bin/entrypoint
COPY docker/signin.sh /usr/local/bin/signin
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint /usr/local/bin/signin && chmod 755 /usr/local/bin/entrypoint /usr/local/bin/signin \
 && mkdir -p /data /cases /evidence /rules/custom && chown 1000:1000 /data /cases && chmod -R a+rX /rules /opt/hayabusa-gui
ENV HAYABUSA_GUI_HOME=/data \
    HAYABUSA_GUI_CASES=/cases \
    HAYABUSA_GUI_UPLOADS=/cases/uploads \
    HAYABUSA_GUI_ROOTS=/evidence:/cases:/rules \
    HAYABUSA_GUI_BIND=0.0.0.0 \
    HAYABUSA_GUI_CONTAINER=1 \
    HAYABUSA_GUI_INSTANCE_FILE=/tmp/hayabusa-gui/instance.json \
    HAYABUSA_GUI_SIGNIN_COMMAND="docker compose exec hayabusa-gui signin" \
    SOC_HAYABUSA_DIR=/opt/hayabusa-gui/hayabusa \
    SOC_RULES_ROOT=/rules \
    HOME=/tmp
USER 1000:1000
WORKDIR /cases
EXPOSE 8765
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s CMD ["soc-server", "ping"]
ENTRYPOINT ["entrypoint"]
CMD ["serve"]
