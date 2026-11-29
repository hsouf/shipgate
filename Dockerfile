# shipgate container image: the CLI plus what the deploy gate shells out to
# (git, ssh-keygen, gittuf). Every input is pinned: base images by digest,
# gittuf by version and SHA-256.

ARG GO_IMAGE=golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
ARG RUNTIME_IMAGE=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev COMMIT=unknown DATE=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w \
        -X github.com/hsouf/shipgate/internal/version.Version=${VERSION} \
        -X github.com/hsouf/shipgate/internal/version.Commit=${COMMIT} \
        -X github.com/hsouf/shipgate/internal/version.Date=${DATE}" \
      -o /out/shipgate ./cmd/shipgate

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS gittuf
ARG TARGETARCH
ARG GITTUF_VERSION=0.18.0
# From https://github.com/gittuf/gittuf/releases/download/v0.18.0/checksums.txt
ARG GITTUF_SHA256_amd64=b860b20d5d2b3b8793e96a701dba5ad46d79174644aff11467def4d03c4245fa
ARG GITTUF_SHA256_arm64=65980176390d362957c94445bd40bc776a69812fdee068f1f8716a34ad23d5d2
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum="$GITTUF_SHA256_amd64" ;; \
      arm64) sum="$GITTUF_SHA256_arm64" ;; \
      *) echo "unsupported arch $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    wget -q -O /gittuf "https://github.com/gittuf/gittuf/releases/download/v${GITTUF_VERSION}/gittuf_${GITTUF_VERSION}_linux_${TARGETARCH}"; \
    echo "$sum  /gittuf" | sha256sum -c -; \
    chmod 0755 /gittuf

FROM ${RUNTIME_IMAGE}
RUN apk add --no-cache git openssh-keygen ca-certificates \
 && addgroup -g 65532 shipgate \
 && adduser -D -H -u 65532 -G shipgate -h /tmp -s /sbin/nologin shipgate
COPY --from=gittuf /gittuf /usr/local/bin/gittuf
COPY --from=build /out/shipgate /usr/local/bin/shipgate
# Read-only root filesystem in the Helm chart: git, ssh-keygen and the
# Sigstore TUF cache write under /tmp (an emptyDir there).
ENV HOME=/tmp
USER 65532:65532
LABEL org.opencontainers.image.source="https://github.com/hsouf/shipgate" \
      org.opencontainers.image.description="Deploy gate: hardware-signed, independently verified deploys" \
      org.opencontainers.image.licenses="Apache-2.0"
ENTRYPOINT ["/usr/local/bin/shipgate"]
