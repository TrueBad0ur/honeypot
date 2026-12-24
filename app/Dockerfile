FROM golang:1.27-alpine3.25 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/honeypot

FROM alpine:3.25
RUN apk add --no-cache ca-certificates \
    && adduser -D -u 1000 honeypot \
    && mkdir -p /project/keys /project/logs /project/geoip \
    && chown -R honeypot:honeypot /project
WORKDIR /project
COPY --from=builder /out/server .
USER honeypot

EXPOSE 2222 11434 2375 8080 6443 10250 10255 2379 8188 8888 4000 7860 8000 3389 11211 23 8443
CMD ["./server", "fakeshell", "-p", "2222", "-k", "keys/id_rsa", "-C"]
