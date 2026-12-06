# ghcr.io/cantainer/cant: the static `cant` binary as an image layer, for any distribution's
# image (Debian, Ubuntu, Fedora, Alpine, distroless):
#
#   COPY --from=ghcr.io/cantainer/cant:VERSION /usr/bin/cant /usr/bin/cant
#
# No RUN steps, so every platform builds without emulation. Built by packaging/image.sh from the
# release's own binaries (the same bytes as the tarball, .deb and .rpm).
FROM scratch
ARG TARGETARCH
COPY --chmod=0755 cant-${TARGETARCH} /usr/bin/cant
COPY links/ /usr/bin/
COPY --chmod=0644 cant-seccomp.json /usr/share/cantainer/cant-seccomp.json
COPY --chmod=0644 LICENSE-MIT LICENSE-APACHE /usr/share/doc/cantainer/
ENTRYPOINT ["/usr/bin/cant"]
