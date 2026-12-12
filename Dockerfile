FROM golang:1.27.5-alpine AS build

WORKDIR /src
ENV GOTOOLCHAIN=local
# The runtime image copies this bundle; install it explicitly so the build does
# not depend on the golang:alpine image happening to include ca-certificates.
RUN apk add --no-cache ca-certificates
COPY go.mod ./
COPY *.go dashboard.html ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/pq-shield .
# Create the config directory owned by the unprivileged runtime user. Files
# mounted over it are still controlled by their host permissions.
RUN mkdir -p /out/etc/pqshield && touch /out/etc/pqshield/.keep

FROM scratch
COPY --from=build /out/pq-shield /pq-shield
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=65532:65532 /out/etc/pqshield/.keep /etc/pqshield/.keep
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/pq-shield"]
# Pass -config explicitly when a config file is mounted, for example:
#   -config /etc/pqshield/config.json
CMD []
