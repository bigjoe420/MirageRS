# MirageRS decoy server image. Multi-stage: build the workspace in a
# Rust image, ship a minimal runtime.
#
# BuildKit cache mounts on the cargo registry and target dir keep
# interrupted or repeated builds incremental; the binary is copied out
# of the mount inside the same RUN because cache mounts do not persist
# into image layers.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build-target \
    CARGO_TARGET_DIR=/build-target cargo build --workspace --release && \
    cp /build-target/release/mirage-server /usr/local/bin/mirage-server

FROM debian:bookworm-slim
RUN useradd --create-home mirage && \
    mkdir -p /data && chown mirage:mirage /data
COPY --from=build /usr/local/bin/mirage-server /usr/local/bin/mirage-server
COPY personas /opt/mirage/personas
USER mirage
ENTRYPOINT ["mirage-server"]
CMD ["stdio"]
