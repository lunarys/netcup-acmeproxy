## Build stage
# Runs on the build host's native platform and cross-compiles for the target
# via GOOS/GOARCH, so multi-arch builds don't need slow QEMU emulation.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/netcup-acmeproxy .

## Runtime stage
# distroless/static instead of scratch: the proxy calls the netcup API over
# HTTPS and needs CA certificates, which distroless ships and keeps current.
FROM gcr.io/distroless/static:nonroot

COPY --from=build /out/netcup-acmeproxy /netcup-acmeproxy

USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/netcup-acmeproxy"]
