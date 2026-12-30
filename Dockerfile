# One image for every Themis node (plan step 3; EDR-DEPLOY-01). The same image runs in staging and,
# later, live: what was tested is what ships. Build it with deploy/staging/staging.sh, which
# builds from one exact commit and never from a working folder with local edits.
#
# Both base images are pinned by digest, and the binaries are built without local paths, so the same
# commit gives the same binaries on any machine. To update a base image, change tag AND digest here.
FROM golang:1.25.10-bookworm@sha256:154bd7001b6eb339e88c964442c0ad6ed5e53f09844cc818a41ce4ecb3ce3b43 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# .git is in the context on purpose: Go stamps the commit into each binary, and the dashboard's
# Settings page shows it. GOTOOLCHAIN=local refuses a silent download of another compiler.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go build -trimpath -buildvcs=true -o /out/bin/ \
      ./cmd/registry ./cmd/evidence ./cmd/knowledge ./cmd/governance ./cmd/communication \
      ./cmd/intelligence ./cmd/dashboard ./cmd/authadmin ./cmd/deliveryctl \
 && go build -trimpath -buildvcs=true -tags=llm -o /out/bin/ ./cmd/intelligence-eval
# Each node applies its migrations from a path relative to its working directory.
RUN find internal -path '*/migrations/*.sql' -exec cp --parents {} /out/ \;

# static: certificates and time zones, no shell and no package manager. nonroot: user 65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG REVISION=unknown
LABEL org.opencontainers.image.revision=$REVISION
WORKDIR /app
COPY --from=build /out/ /app/
ENV PATH=/app/bin
# No default command: each container names its node (registry, evidence, knowledge, ...).
