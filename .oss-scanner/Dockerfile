FROM rust:1.100-trixie

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates clang cmake git pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

ARG CARGO_BUILD_JOBS=4

ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} \
    CARGO_NET_RETRY=10

# Fetches the crates.io deps and the mecmcp git deps (public tag v0.36.0).
RUN for attempt in 1 2 3 4 5; do cargo fetch --locked && exit 0; sleep 5; done; exit 1

ENV CARGO_NET_OFFLINE=true

# Same targets CI builds and tests (build + test, whole workspace).
RUN cargo build --locked --workspace --all-targets

RUN cargo test --locked --workspace --no-fail-fast
