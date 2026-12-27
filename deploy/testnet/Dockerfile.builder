# Debian 12 builder for the TN-1 package images (OPERATOR.md section 3: the runtime ABI is bookworm's glibc)
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# Signed Bookworm indexes for the pinned December base, including the security update.
RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources \
    && printf '%s\n' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261226T000000Z/ bookworm main' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261226T000000Z/ bookworm-security main' \
        > /etc/apt/sources.list
RUN apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=30 -o APT::Update::Error-Mode=any update && apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=30 install -y --no-install-recommends build-essential clang libclang-dev pkg-config libssl-dev git curl jq python3 ca-certificates make xz-utils && rm -rf /var/lib/apt/lists/*
COPY --from=golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:/root/.cargo/bin:$PATH CARGO_HOME=/root/.cargo RUSTUP_HOME=/root/.rustup
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.97.1
COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker
