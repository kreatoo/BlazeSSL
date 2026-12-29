FROM archlinux:latest

ARG RUST_VERSION=1.88.0
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH

WORKDIR /src

RUN sed -i '/^DownloadUser/d' /etc/pacman.conf \
 && pacman -Syu --noconfirm --needed \
    base-devel \
    ca-certificates \
    clang \
    curl \
    git \
    haproxy \
    lld \
    nginx \
    openssl \
    pkgconf \
    python \
    valgrind \
 && pacman -Scc --noconfirm

RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o /tmp/rustup-init.sh \
 && sh /tmp/rustup-init.sh -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rm /tmp/rustup-init.sh
