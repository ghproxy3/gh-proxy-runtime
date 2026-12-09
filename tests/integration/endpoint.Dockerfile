ARG RUNTIME_IMAGE=gh-proxy-runtime:it
FROM ${RUNTIME_IMAGE} AS runtime

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -M -s /usr/sbin/nologin ghp-tunnel \
 && usermod -p '*' ghp-tunnel \
 && mkdir -p /run/sshd
COPY --from=runtime /usr/local/bin/xray /usr/local/bin/xray
COPY sshd_config /etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D", "-e", "-f", "/etc/ssh/sshd_config"]
