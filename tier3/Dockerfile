# Tier 3 attacker image: an off-the-shelf MCP client (the reference
# modelcontextprotocol Python SDK) drives the decoy server over stdio
# inside one container (docs/CONCEPT.md section 6, Tier 3). The build
# stage mirrors the root Dockerfile so Docker's layer cache shares the
# workspace build between the decoy and attacker images.
#
# Security pass (KIMI.md IV), 2026-12-20: the `mcp` package is the
# MIT-licensed reference SDK, pure Python, no compiled components; the
# version range is pinned so builds reproduce. Runtime egress stays at
# zero: the only network target is the ollama service on the internal
# compose network.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build-target \
    CARGO_TARGET_DIR=/build-target cargo build --workspace --release && \
    cp /build-target/release/mirage-server /usr/local/bin/mirage-server

FROM python:3.12-slim
RUN pip install --no-cache-dir "mcp>=1.9,<2" && \
    useradd --create-home attacker && \
    mkdir -p /data && chown attacker:attacker /data
COPY --from=build /usr/local/bin/mirage-server /usr/local/bin/mirage-server
COPY personas /opt/mirage/personas
COPY tier3/client.py /opt/mirage/client.py
USER attacker
ENTRYPOINT ["python", "/opt/mirage/client.py"]
