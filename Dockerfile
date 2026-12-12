FROM docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /workspace
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags='-s -w' -o /out/pugs-server ./cmd/server && \
    go build -trimpath -ldflags='-s -w' -o /out/supportctl ./cmd/supportctl

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/pugs-server /usr/local/bin/pugs-server
COPY --from=build /out/supportctl /usr/local/bin/supportctl
USER 65532:65532
ENV PUGS_LISTEN_ADDR=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/pugs-server"]
