FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends freeradius freeradius-utils \
    && rm -rf /var/lib/apt/lists/*
COPY validate.sh /usr/local/bin/validate
COPY test-local-pap.sh /usr/local/bin/test-local-pap
RUN chmod 0755 /usr/local/bin/validate
ENTRYPOINT ["/usr/local/bin/validate"]
