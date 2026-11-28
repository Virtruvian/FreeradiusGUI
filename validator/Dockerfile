FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends freeradius freeradius-utils \
    && rm -rf /var/lib/apt/lists/*
COPY validate.sh /usr/local/bin/validate
COPY test-local-pap.sh /usr/local/bin/test-local-pap
COPY radius-start.sh /usr/local/bin/radius-start
COPY radius-health.sh /usr/local/bin/radius-health
RUN chmod 0755 /usr/local/bin/validate /usr/local/bin/test-local-pap /usr/local/bin/radius-start /usr/local/bin/radius-health \
    && for script in validate test-local-pap radius-start radius-health; do /bin/sh -n "/usr/local/bin/$script" || exit 1; done
ENTRYPOINT ["/usr/local/bin/validate"]
