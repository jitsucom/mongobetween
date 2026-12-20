FROM golang:1.26.12 AS build
WORKDIR /go/src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 make

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
ENV TZ=UTC
COPY --from=build /go/src/bin/mongobetween /mongobetween
USER 65532:65532
ENTRYPOINT ["/mongobetween"]
