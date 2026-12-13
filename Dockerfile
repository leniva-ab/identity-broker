# Builds the broker and the end-to-end fakes from one source tree. The last stage is the broker, so
# a plain `docker build` gives the production image; `--target fakes` gives the test helper.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
ARG VERSION=dev
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ibroker ./cmd/ibroker \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /out/fakes ./test/fakes/cmd/fakes

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS fakes
COPY --from=build /out/fakes /fakes
USER nonroot
ENTRYPOINT ["/fakes"]

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/ibroker /ibroker
USER nonroot
ENTRYPOINT ["/ibroker"]
CMD ["serve"]
