# syntax=docker/dockerfile:1
# Build context: the repository root.

FROM --platform=$BUILDPLATFORM golang:1.26.11 AS build
ARG TARGETOS
ARG TARGETARCH
ENV GOWORK=off
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/auth-server ./cmd/auth-server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/auth-server /auth-server
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/auth-server"]
CMD ["serve"]
