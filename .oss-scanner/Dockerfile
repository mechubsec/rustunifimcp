FROM rust:1.100-trixie

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates clang cmake git pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

ARG CARGO_BUILD_JOBS=4

ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}

# Fetches the crates.io deps and the mecmcp git deps (public tag v0.36.0).
RUN cargo fetch --locked

ENV CARGO_NET_OFFLINE=true

# Same targets CI builds and tests (build + test, whole workspace).
RUN cargo build --locked --workspace --all-targets

# Skipped: the_entrypoint_pre_provisions_an_audit_hmac_key reads the repository's
# root Dockerfile, which the scanner's build context hides via .dockerignore.
RUN cargo test --locked --workspace --no-fail-fast -- \
      --skip the_entrypoint_pre_provisions_an_audit_hmac_key
