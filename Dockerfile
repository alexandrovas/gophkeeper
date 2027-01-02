FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/server ./cmd/server
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /gophkeeper-server ./cmd/server

FROM alpine:3.23
COPY --from=ghcr.io/grpc-ecosystem/grpc-health-probe:v0.4.38 /ko-app/grpc-health-probe /usr/local/bin/grpc_health_probe
COPY --from=build /gophkeeper-server /usr/local/bin/gophkeeper-server
USER nobody
ENTRYPOINT ["gophkeeper-server", "serve"]
