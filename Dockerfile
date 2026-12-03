# syntax=docker/dockerfile:1.7

# ---------- builder ----------
FROM rust:1-slim-bookworm AS builder

WORKDIR /build

# Build only the real application. Do not create a placeholder main/binary:
# a cached placeholder exits successfully without ever starting the server.
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# Cache downloads, not application artifacts. Verify the resulting executable
# without starting the LAN scanner; an empty placeholder must fail the build.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release --locked \
    && strip target/release/lansight \
    && target/release/lansight --version | grep -E '^lansight [0-9]+\.[0-9]+\.[0-9]+'

# ---------- runtime ----------
FROM debian:bookworm-slim

# iproute2 → `ip neigh` (host ARP cache)
# dnsutils → `nslookup` (reverse DNS)
# curl → HTTP health check (also when dashboard authentication is enabled)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iproute2 \
        dnsutils \
        curl \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/lansight /usr/local/bin/lansight

ENV PORT=28080 \
    DATA_DIR=/data

RUN mkdir -p /data

EXPOSE 28080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl --fail --silent --show-error --noproxy '*' --max-time 3 "http://127.0.0.1:${PORT}/healthz" || exit 1

# NOTE: container must be run with --network host (or equivalent in Coolify),
# otherwise scanning will see only Docker's internal bridge.
CMD ["lansight"]
