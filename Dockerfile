FROM debian:bookworm-slim

# Same Xray release as the gh-proxy backend, checked against the published SHA-256.
ARG XRAY_VERSION=v25.8.3
ARG XRAY_SHA256=f3f69cdccdf3443f25248f65bec0f621a7bd05c9d6fbbd5d9f064a8fce70f0fc

SHELL ["/bin/bash", "-euxo", "pipefail", "-c"]

# Package versions follow Debian bookworm security updates; the Xray binary is the pinned part.
# hadolint ignore=DL3008
RUN apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl openssh-client python3 unzip; \
    curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip" -o /tmp/xray.zip; \
    echo "${XRAY_SHA256}  /tmp/xray.zip" | sha256sum -c -; \
    unzip -j /tmp/xray.zip xray -d /usr/local/bin; \
    chmod 0755 /usr/local/bin/xray; \
    rm -f /tmp/xray.zip; \
    apt-get purge -y unzip; \
    apt-get autoremove -y; \
    rm -rf /var/lib/apt/lists/*; \
    /usr/local/bin/xray version

COPY runtime/ghp_runtime.py /usr/local/lib/ghp-runtime/ghp_runtime.py
RUN chmod 0755 /usr/local/lib/ghp-runtime/ghp_runtime.py; \
    ln -s /usr/local/lib/ghp-runtime/ghp_runtime.py /usr/local/bin/ghp-runtime

CMD ["/usr/local/bin/ghp-runtime", "run"]
