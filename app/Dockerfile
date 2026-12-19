FROM golang:1.27-alpine3.25 AS builder
RUN apk add --no-cache build-base
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/honeypot

FROM alpine:3.25
RUN apk add --no-cache ca-certificates \
    && adduser -D -u 1000 honeypot \
    && mkdir -p /project/db /project/keys /project/logs \
    && chown -R honeypot:honeypot /project
WORKDIR /project
COPY --from=builder /out/server .
USER honeypot

EXPOSE 2222 11434 2375 8080 6443 10250 8443
CMD ["./server", "fakeshell", "-p", "2222", "-k", "keys/id_rsa", "-C"]
