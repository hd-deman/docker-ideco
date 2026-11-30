FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl tini python3 iproute2 procps xauth xkb-data xvfb xdotool x11-utils \
    libx11-xcb1 libx11-6 libxcb1 libfontconfig1 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=755 entrypoint.py /usr/local/bin/ideco
COPY --chmod=755 ideco-client /usr/local/bin/ideco-client
RUN ln -s ideco-client /usr/local/bin/ideco-service
ENV LANG=C.UTF-8
ENTRYPOINT ["/usr/bin/tini","-g","--","/usr/local/bin/ideco"]
CMD ["service"]
