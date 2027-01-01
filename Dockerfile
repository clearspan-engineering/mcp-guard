# Multi-stage distroless / scratch static build for mcp-guard
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=0.2.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/mcp-guard ./cmd/mcp-guard

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/mcp-guard /usr/local/bin/mcp-guard
COPY policies/example-prod-policy.json /etc/mcp-guard/policy.json
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/mcp-guard"]
CMD ["--mode", "http", "--listen", ":8443", "--policy", "/etc/mcp-guard/policy.json"]
