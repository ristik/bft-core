# syntax=docker/dockerfile:1
FROM debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587
COPY debian-packages.txt /opt/validator/debian-packages.txt
RUN apt-get update && xargs -r apt-get install -y --no-install-recommends < /opt/validator/debian-packages.txt \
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
