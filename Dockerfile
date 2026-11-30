# mikrotik-vless: Xray + hev-socks5-tunnel + controller, for MikroTik RouterOS containers (arm64, arm, amd64).
# No RUN step executes on the target architecture, so the image builds without QEMU:
# the target rootfs is assembled on the build machine with `apk --root --arch`.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    GOARM=7 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/zrouter ./cmd/zrouter

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS base

FROM --platform=$BUILDPLATFORM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f AS fetch
ARG TARGETARCH
# versions are pinned together with SHA256 of their release files (update both)
ARG XRAY_VERSION=26.11.9
ARG HEV_VERSION=2.20.0
# FLAVOR=full adds sing-box (Hysteria2/TUIC)
ARG FLAVOR=lite
ARG SINGBOX_VERSION=1.14.6
RUN apk add --no-cache curl unzip
COPY --from=base / /rootfs
RUN set -e; \
    case "$TARGETARCH" in \
      arm64) XA=arm64-v8a; HA=arm64;   AA=aarch64; SA=arm64; SS=7c38264607307de3d2d715f231833b329d84720da4cfd820400ff7ec7ca0d5ea; \
             XS=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be; HS=092c9fd2d6ceddec16450821c8b60e7b9d52e7671e5dd810d8df12c776519073 ;; \
      arm)   XA=arm32-v7a; HA=arm32v7; AA=armv7; SA=armv7; SS=ab9352bdabcd481258566fef3dccc7738e8b022cef99993c707d0225be21466d; \
             XS=19c51e08a6562705fb1cb032a84fd87df21d7e27b194f035be7e754dbe3a97b3; HS=f29ba40bc30777ce5691a5bac9c7ee732b3b2a545fc5928aac6d6f97c4ce6e5b ;; \
      amd64) XA=64;        HA=x86_64;  AA=x86_64; SA=amd64; SS=273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b; \
             XS=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82; HS=e41895a668b2c1d3f80d3e84ea4f1280cd2c54dd8adfadc59d29351d1a76c528 ;; \
      *) echo "unsupported $TARGETARCH"; exit 1 ;; \
    esac; \
    apk add --no-cache --root /rootfs --arch "$AA" --no-scripts iproute2-minimal ca-certificates-bundle; \
    rm -rf /rootfs/var/cache/apk/*; \
    curl -fsSL -o /tmp/x.zip "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-${XA}.zip"; \
    echo "$XS  /tmp/x.zip" | sha256sum -c -; \
    unzip -o /tmp/x.zip xray -d /rootfs/usr/local/bin; \
    curl -fsSL -o /rootfs/usr/local/bin/hev-socks5-tunnel \
      "https://github.com/heiher/hev-socks5-tunnel/releases/download/${HEV_VERSION}/hev-socks5-tunnel-linux-${HA}"; \
    echo "$HS  /rootfs/usr/local/bin/hev-socks5-tunnel" | sha256sum -c -; \
    if [ "$FLAVOR" = full ]; then \
      SF="sing-box-${SINGBOX_VERSION}-linux-${SA}"; \
      curl -fsSL -o /tmp/sb.tgz "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/${SF}.tar.gz"; \
      echo "$SS  /tmp/sb.tgz" | sha256sum -c -; \
      tar xzf /tmp/sb.tgz -C /tmp "${SF}/sing-box"; mv "/tmp/${SF}/sing-box" /rootfs/usr/local/bin/sing-box; \
      chmod 0755 /rootfs/usr/local/bin/sing-box; \
    fi; \
    chmod 0755 /rootfs/usr/local/bin/xray /rootfs/usr/local/bin/hev-socks5-tunnel
COPY --from=build /out/zrouter /rootfs/usr/local/bin/zrouter
COPY rootfs/hev.yml /rootfs/etc/hev.yml
COPY --chmod=0755 rootfs/entrypoint.sh /rootfs/entrypoint.sh

FROM scratch
COPY --from=fetch /rootfs /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TZ=Europe/Moscow
EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
