FROM --platform=$BUILDPLATFORM golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

RUN <<'EOF'
set -eu
export GOOS="$TARGETOS" GOARCH="$TARGETARCH"
cmds="sig0lease sig0lease-client sig0lease-srp-client sig0lease-agent"
pkgs=
for cmd in $cmds; do
  go build -trimpath -buildvcs=false -ldflags "-s -w" -o "/rootfs/usr/bin/$cmd" "./cmd/$cmd"
  pkgs="$pkgs ./cmd/$cmd"
done

lic=/rootfs/usr/share/licenses/sig0lease
install -Dm644 LICENSE "$lic/LICENSE"
install -Dm644 README.md "$lic/README.md"

goroot=$(go env GOROOT)
install -Dm644 "$goroot/LICENSE" "$lic/third_party/go/LICENSE"
install -Dm644 "$goroot/PATENTS" "$lic/third_party/go/PATENTS"
(cd "$goroot/src/vendor" && find . -name LICENSE -o -name PATENTS) | while read -r f; do
  install -Dm644 "$goroot/src/vendor/$f" "$lic/third_party/go/vendor/${f#./}"
done

echo "go $(go env GOVERSION)" > "$lic/third_party/MODULES"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' $pkgs \
  | sort -u > /tmp/modules
test -s /tmp/modules
while read -r path version dir; do
  echo "$path $version" >> "$lic/third_party/MODULES"
  found=
  for f in "$dir"/LICEN[CS]E* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/PATENTS* "$dir"/AUTHORS* "$dir"/CONTRIBUTORS*; do
    [ -f "$f" ] || continue
    install -Dm644 "$f" "$lic/third_party/$path/${f##*/}"
    found=1
  done
  if [ -z "$found" ]; then
    echo "error: $path $version ships no license file" >&2
    exit 1
  fi
done < /tmp/modules

install -Dm644 config.yaml /rootfs/usr/share/doc/sig0lease/config.example.yaml
install -d -m 0750 /rootfs/var/lib/sig0lease /rootfs/var/lib/sig0lease/data
EOF

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /rootfs/usr /usr
COPY --from=build --chown=65532:65532 /rootfs/var/lib/sig0lease /var/lib/sig0lease

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="sig0lease" \
      org.opencontainers.image.description="DNS lease proxy with SIG(0) authentication (RFC 9664) and Service Registration Protocol (RFC 9665), distroless and non-root" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later AND BSD-3-Clause AND MIT AND Apache-2.0 AND MPL-2.0 AND GPL-2.0-only AND GPL-2.0-or-later" \
      org.opencontainers.image.vendor="NetworkCommons" \
      org.opencontainers.image.url="https://github.com/NetworkCommons/sig0lease" \
      org.opencontainers.image.source="https://github.com/NetworkCommons/sig0lease" \
      org.opencontainers.image.documentation="https://github.com/NetworkCommons/sig0lease/blob/main/docs/container.md" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"

USER 65532:65532
WORKDIR /var/lib/sig0lease
ENTRYPOINT ["/usr/bin/sig0lease"]
CMD ["config.yaml"]
