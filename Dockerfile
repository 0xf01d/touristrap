FROM golang:1.27.5-alpine3.25 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go test -count=1 -timeout=60s ./... \
    && CGO_ENABLED=0 go vet ./... \
    && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/touristrap .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/touristrap /usr/local/bin/touristrap
USER nonroot:nonroot
EXPOSE 3456
ENTRYPOINT ["/usr/local/bin/touristrap"]
