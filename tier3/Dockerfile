# Tier 3 attacker image: an off-the-shelf MCP client (the reference
# modelcontextprotocol Python SDK) drives the decoy server over stdio
# inside one container (docs/CONCEPT.md section 6, Tier 3). The build
# stage mirrors the root Dockerfile so Docker's layer cache shares the
# workspace build between the decoy and attacker images.
#
# Security pass (KIMI.md IV), 2026-12-23: base images are digest-pinned
# and the MIT-licensed MCP SDK plus its transitive dependencies install
# only from a hash-locked requirements file. Runtime egress stays at zero:
# the only network target is the ollama service on the internal network.
FROM rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build-target \
    CARGO_TARGET_DIR=/build-target cargo build --workspace --release && \
    cp /build-target/release/mirage-server /usr/local/bin/mirage-server

FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
COPY tier3/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && \
    rm /tmp/requirements.txt && \
    useradd --create-home attacker && \
    mkdir -p /data && chown attacker:attacker /data
COPY --from=build /usr/local/bin/mirage-server /usr/local/bin/mirage-server
COPY personas /opt/mirage/personas
COPY tier3/client.py /opt/mirage/client.py
USER attacker
ENTRYPOINT ["python", "/opt/mirage/client.py"]
