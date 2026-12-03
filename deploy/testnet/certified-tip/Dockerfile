ARG GO_IMAGE
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY . ./
# bft-go-base's certificate types use libsecp256k1. Keep the signer and its
# DNS resolver self-contained in the scratch image.
RUN CGO_ENABLED=1 go build -mod=readonly -trimpath -tags netgo,osusergo \
    -ldflags '-linkmode=external -extldflags=-static' -o /certified-tip ./deploy/testnet/certified-tip

FROM scratch
COPY --from=build /certified-tip /certified-tip
USER 10002:10002
ENTRYPOINT ["/certified-tip"]
