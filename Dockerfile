# Build stage
FROM golang:1.23-alpine AS builder

WORKDIR /app

COPY . .
RUN go mod download && \
    CGO_ENABLED=0 GOOS=linux go build -o /bin/server ./cmd/server

# Runtime image
FROM alpine:3.19

RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /bin/server /server
COPY --from=builder /app/migrations /migrations
ENTRYPOINT ["/server"]
