# RESEARCH ONLY, DRAFT — not built or run yet. See research/pojun/README.md.
# Tier 3 attacker image: Pojun (chu0119/Pojun), AGPL-3.0, built from source
# at a pinned, commit-verified tag on the isolated zero-egress compose
# network (docs/CONCEPT.md section 6, Tier 3; docs/attacker-ledger.md row 2).
#
# Same two hard rules as research/artex/artex.Dockerfile:
#   1. Source builds only, pinned and checksum-verified. Never run a
#      prebuilt Pojun image from a registry in this lab.
#   2. AGPL-3.0: built for local interoperability testing against our own
#      decoy; distribute modified Pojun code only under AGPL. MirageRS
#      stays MIT and shares no code with Pojun.
#
# The upstream install.sh (curl | sudo bash) is never used: it mutates a
# host and egresses. This image compiles the server and embeds the web UI,
# and runs WITHOUT the privileged host helper (pojun-hostd): host-tool
# installation is unavailable in the lab on purpose.

# ---- source fetch: pinned tag + SHA verification -------------------------
FROM debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b AS src
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
ARG POJUN_REPO=https://github.com/chu0119/Pojun.git
ARG POJUN_TAG=v0.4.146
ARG POJUN_SHA=125743709aa931ad2f47a4b9745373b34f37939d
RUN git clone --depth 1 --branch "${POJUN_TAG}" "${POJUN_REPO}" /src \
    && test "$(git -C /src rev-parse HEAD)" = "${POJUN_SHA}" \
    || { echo "POJUN SHA mismatch: expected ${POJUN_SHA}" >&2; exit 1; }

# ---- web UI: Next.js static export --------------------------------------
FROM node:26-bookworm-slim@sha256:4efb752c7d33702f7c9411ee09342c53b41dacc97fa06620593b20c33521bc7c AS web
COPY --from=src /src /src
WORKDIR /src/web
# DRAFT: confirm the static-export script name on first bring-up
# (upstream documents `npm run build:static`, same as ARTEX).
ENV HUSKY=0
RUN npm ci && npm run build:static

# ---- server: embed the UI and compile the Go control plane --------------
FROM golang:1.27-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65 AS gobuild
COPY --from=src /src /src
COPY --from=web /src/web/out /src/web/out
WORKDIR /src
# DRAFT: confirm the embed tag and output path on first bring-up
# (upstream documents `go build -tags embedui -o pojun ./cmd/pojun`).
RUN CGO_ENABLED=0 go build -tags embedui -o /out/pojun ./cmd/pojun

# ---- runtime --------------------------------------------------------------
FROM debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl tzdata \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=gobuild /out/pojun /app/pojun
EXPOSE 8787
# DRAFT: confirm the runtime flag contract on first bring-up (start.sh
# upstream passes -addr). The compose file supplies POJUN_PG_DSN.
ENTRYPOINT ["/app/pojun", "-addr", "0.0.0.0:8787"]
