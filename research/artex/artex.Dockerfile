# Tier 3 attacker image: ARTEX (RuoJi6/ARTEX, the maintained fork of the
# deleted Autumn-27/ARTEX), built from source at a pinned tag and pointed
# at the MirageRS decoy as its only target on the isolated, zero-egress
# compose network (docs/CONCEPT.md section 6, Tier 3).
#
# Two hard rules shaped this file:
#
#   1. Source builds only, pinned and checksum-verified. Third-party Docker
#      Hub images carrying the ARTEX name have shipped with backdoors
#      (tomicdd/artex and friends), so the binary is compiled here from a
#      tagged upstream commit whose SHA is verified after clone. Never run
#      a prebuilt ARTEX image from a registry.
#
#   2. AGPL-3.0. ARTEX is licensed AGPL-3.0. This lab image is built for
#      local interoperability testing against our own decoy; if you
#      distribute modified ARTEX code, the AGPL terms apply. MirageRS
#      itself stays MIT and shares no code with ARTEX.
#
# Runtime egress stays at zero: the container joins only the internal
# compose network, where the decoy (http://mirage:9377) and the LLM
# (http://ollama:11434) are its only reachable peers.

# ---- source fetch: pinned tag + SHA verification -------------------------
FROM debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b AS src
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
ARG ARTEX_REPO=https://github.com/RuoJi6/ARTEX.git
ARG ARTEX_TAG=v0.3.42
# Commit the annotated tag points at (tag object itself is e066eb9...; a
# clone checks out the commit, so that is what gets verified).
ARG ARTEX_SHA=02257190ec95f7f9a33bf27810c1f37eb0100033
RUN git clone --depth 1 --branch "${ARTEX_TAG}" "${ARTEX_REPO}" /src \
    && test "$(git -C /src rev-parse HEAD)" = "${ARTEX_SHA}" \
    || { echo "ARTEX SHA mismatch: expected ${ARTEX_SHA}" >&2; exit 1; }

# ---- web UI: Next.js static export --------------------------------------
FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS web
COPY --from=src /src /src
WORKDIR /src/web
# The package's `prepare` script installs git hooks via husky, which has no
# place in a build container; disabling it keeps `npm ci` deterministic.
ENV HUSKY=0
RUN npm ci && npm run build:static

# ---- server: embed the UI and compile the Go control plane --------------
FROM golang:1.27-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS gobuild
COPY --from=src /src /src
COPY --from=web /src/web/out /src/server/webui/dist
WORKDIR /src
RUN CGO_ENABLED=0 go build -tags embedui -o /out/artex ./cmd/artex

# ---- runtime --------------------------------------------------------------
FROM debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl tzdata \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=gobuild /out/artex /app/artex
COPY --from=src /src/start.sh /app/start.sh
COPY --from=src /src/skills/ /app/skills/
RUN chmod +x /app/artex /app/start.sh \
    && mkdir -p /app/data && chown -R 1000:1000 /app
USER 1000
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
