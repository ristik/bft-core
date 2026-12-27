# The public JS SDK's trust-base acceptance client: the upstream SDK at the pinned commit (pins.json), built from source, and client.mjs.
# docker build --build-arg SDK_REPO=... --build-arg SDK_COMMIT=... -f js/Dockerfile js
FROM node:22.24.0-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
ARG SDK_REPO
ARG SDK_COMMIT
# Signed Bookworm indexes for the pinned December base, including the security update.
RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources \
    && printf '%s\n' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261226T000000Z/ bookworm main' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261226T000000Z/ bookworm-security main' \
        > /etc/apt/sources.list
RUN apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=30 -o APT::Update::Error-Mode=any update && apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=30 install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN test -n "$SDK_REPO" && test -n "$SDK_COMMIT" \
 && git init -q /sdk && cd /sdk && git remote add origin "$SDK_REPO" && git fetch -q --depth 1 origin "$SDK_COMMIT" && git checkout -q --detach FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$SDK_COMMIT" \
 && npm ci --ignore-scripts --no-audit --no-fund && npm run build
COPY client.mjs /client/client.mjs
ENV SDK_DIR=/sdk
ENV SDK_COMMIT=$SDK_COMMIT
USER 10001:10001
ENTRYPOINT ["node", "/client/client.mjs"]
