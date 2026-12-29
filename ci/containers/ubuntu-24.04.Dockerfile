FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

ARG RUST_VERSION=1.88.0
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH

WORKDIR /src

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    clang-format \
    curl \
    git \
    haproxy \
    libssl-dev \
    lld \
    nginx \
    openssl \
    pkg-config \
    python3 \
    valgrind \
 && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o /tmp/rustup-init.sh \
 && sh /tmp/rustup-init.sh -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rm /tmp/rustup-init.sh
