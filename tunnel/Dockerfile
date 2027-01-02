FROM alpine:3.22

ARG GOST_VERSION=3.3.3
ARG TARGETARCH

RUN apk add --no-cache openvpn iptables iproute2 ca-certificates \
 && case "$TARGETARCH" in \
      amd64) GOST_SHA=f4c1255dc892a7014c0ad6e5f1c3573108f7bea4403f04f21873406ab58aa666 ;; \
      arm64) GOST_SHA=4c704c92df6eeea8a3b08d0de4fd3c44343095a20136b3b6cf334f98d2f174ab ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && wget -q -T 60 -O /tmp/gost.tar.gz \
      "https://github.com/go-gost/gost/releases/download/v${GOST_VERSION}/gost_${GOST_VERSION}_linux_${TARGETARCH}.tar.gz" \
 && echo "${GOST_SHA}  /tmp/gost.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/gost.tar.gz -C /usr/local/bin gost \
 && chmod 0755 /usr/local/bin/gost \
 && rm -f /tmp/gost.tar.gz

COPY entrypoint.sh killswitch.sh /usr/local/bin/
RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/killswitch.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
