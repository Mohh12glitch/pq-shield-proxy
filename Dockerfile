FROM golang:1.27.5-alpine AS build

WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod ./
COPY *.go dashboard.html ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/pq-shield .

FROM scratch
COPY --from=build /out/pq-shield /pq-shield
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/pq-shield"]
CMD ["-config", "/etc/pqshield/config.json"]
