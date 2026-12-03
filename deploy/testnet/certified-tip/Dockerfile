ARG GO_IMAGE
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY main.go ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /certified-tip .

FROM scratch
COPY --from=build /certified-tip /certified-tip
USER 10002:10002
ENTRYPOINT ["/certified-tip"]
