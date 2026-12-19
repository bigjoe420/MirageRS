# MirageRS decoy server image. Multi-stage: build the workspace in a
# Rust image, ship a minimal runtime. Unvalidated until Docker exists on
# the build host (see docker-compose.yml header note).
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --workspace --release

FROM debian:bookworm-slim
RUN useradd --create-home mirage
COPY --from=build /src/target/release/mirage-server /usr/local/bin/mirage-server
COPY personas /opt/mirage/personas
USER mirage
ENTRYPOINT ["mirage-server"]
CMD ["stdio"]
