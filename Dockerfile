FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go tool templ generate
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/kanidm-admin ./cmd/kanidm-admin
RUN mkdir -p /out/data

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/kanidm-admin /kanidm-admin
COPY --from=build --chown=65532:65532 /out/data /var/lib/kanidm-admin
ENV KANIDM_ADMIN_LISTEN=0.0.0.0:8080 \
    KANIDM_ADMIN_AUDIT_LOG=/var/lib/kanidm-admin/audit.jsonl
VOLUME ["/var/lib/kanidm-admin"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/kanidm-admin", "healthcheck"]
USER nonroot:nonroot
ENTRYPOINT ["/kanidm-admin"]
