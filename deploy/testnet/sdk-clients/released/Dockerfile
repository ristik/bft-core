# Build with sdk-clients as the context. Only the client is compiled.
FROM node:22.23.4-bookworm-slim@sha256:de170b39439eb0e5a3444ad7d60b015614a381e10fecae2e30ec9e735122f38d AS js
WORKDIR /client
COPY released/js/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY released/js/client.mjs ./
ENTRYPOINT ["node", "client.mjs"]

FROM eclipse-temurin:21-jdk-jammy@sha256:4b1a74fbffbe6b4e7b6f0171a472478282fb463790a51edf10e465d578f22b69 AS java
WORKDIR /client
ADD --checksum=sha256:46ee2ea8a8402b6ccbf3cb4ccf0a8506a6ceaf68cfec3c6dc31f20ece2d0ee7d https://jitpack.io/com/github/unicitynetwork/state-transition-sdk-java/3.0.1/state-transition-sdk-java-3.0.1-jvm.jar /sdk.jar
ADD --checksum=sha256:a4b4158601f8636cdeeab09bd76afb640030bb5b144aafe261a5e8af027dc612 https://services.gradle.org/distributions/gradle-8.8-bin.zip /gradle.zip
COPY java/build.gradle.kts java/settings.gradle.kts ./
COPY released/java/SdkClient.java src/main/java/acceptance/
ENV SDK_JAR=/sdk.jar
RUN chmod 0644 /sdk.jar && jar xf /gradle.zip && sh gradle-8.8/bin/gradle --no-daemon installDist
ENTRYPOINT ["/client/build/install/client/bin/client"]

FROM rust:1.90-bookworm@sha256:3914072ca0c3b8aad871db9169a651ccfce30cf58303e5d6f2db16d1d8a7e58f AS rust
WORKDIR /client
COPY released/rust/ ./
# There is no registry checksum to commit while the package is unpublished.
# Resolve the exact release once and retain the lock alongside the evidence.
RUN cargo generate-lockfile && cargo build --locked
ENTRYPOINT ["/client/target/debug/released-token-client"]
