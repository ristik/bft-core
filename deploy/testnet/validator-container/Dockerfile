# syntax=docker/dockerfile:1
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
COPY debian-packages.txt /opt/validator/debian-packages.txt
# Signed Bookworm indexes for the pinned December base, including the security update.
RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources \
    && printf '%s\n' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261226T000000Z/ bookworm main' \
        'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261226T000000Z/ bookworm-security main' \
        > /etc/apt/sources.list
RUN apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=30 -o APT::Update::Error-Mode=any update && xargs -r apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=30 install -y --no-install-recommends < /opt/validator/debian-packages.txt \
    && find /var/lib/apt/lists -type f -delete \
    && install -d -m 0755 /opt/validator/faucet \
    && install -d -m 0700 -o 10001 -g 10001 /data
COPY --chmod=755 ubft unicity-reth cast handoff-ubft /usr/local/bin/
COPY --chmod=755 validator.py /usr/local/bin/ubft-validator
COPY --chmod=644 recovery_election.py ureth_key.py utb_protocol.py /usr/local/bin/
COPY --chmod=644 release-lock.json validator_rpc.py gateway.py public_relay.py evm_keys.py /opt/validator/
COPY --chmod=644 faucet/gateway.py /opt/validator/faucet/
USER 10001:10001
ENV UBFT_HOME=/data
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/ubft-validator"]
