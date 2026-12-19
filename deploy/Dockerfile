FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go-voy ./go-voy
COPY aigw-control-plane ./aigw-control-plane
WORKDIR /src/aigw-control-plane
RUN CGO_ENABLED=0 go build -o /out/aigw-control-plane ./cmd/aigw-control-plane && \
    CGO_ENABLED=0 go build -o /out/aigwctl ./cmd/aigwctl

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /out/aigw-control-plane /usr/local/bin/aigw-control-plane
COPY --from=builder /out/aigwctl /usr/local/bin/aigwctl
EXPOSE 18010 18011 18012 18013 18080
ENTRYPOINT ["/usr/local/bin/aigw-control-plane"]
