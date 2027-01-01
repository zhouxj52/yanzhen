FROM mirror.gcr.io/library/golang:1.26-alpine
WORKDIR /deps
ENV GOTOOLCHAIN=local GOENV=off GOWORK=off CGO_ENABLED=0 GOMAXPROCS=2
COPY go.mod go.sum ./
RUN go mod download && go mod verify
ENV GOPROXY=off GOCACHE=/tmp/cache
USER 65534:65534
