FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends freeradius freeradius-utils python3 python3-cryptography eapoltest \
    && rm -rf /var/lib/apt/lists/*
COPY validate.sh /usr/local/bin/validate
COPY test-local-pap.sh /usr/local/bin/test-local-pap
COPY radius-start.sh /usr/local/bin/radius-start
COPY radius-health.sh /usr/local/bin/radius-health
COPY radius-status.sh /usr/local/bin/radius-status
RUN chmod 0755 /usr/local/bin/validate /usr/local/bin/test-local-pap /usr/local/bin/radius-start /usr/local/bin/radius-health /usr/local/bin/radius-status \
    && for script in validate test-local-pap radius-start radius-health radius-status; do /bin/sh -n "/usr/local/bin/$script" || exit 1; done
COPY eap-check.py /usr/local/bin/eap-check.py
RUN chmod 0644 /usr/local/bin/eap-check.py && python3 -m py_compile /usr/local/bin/eap-check.py \
    && python3 -c "import runpy; runpy.run_path('/usr/local/bin/eap-check.py')"
COPY validation-worker.py /usr/local/bin/validation-worker.py
RUN chmod 0644 /usr/local/bin/validation-worker.py && python3 -m py_compile /usr/local/bin/validation-worker.py \
    && python3 -c "import runpy; runpy.run_path('/usr/local/bin/validation-worker.py')"
COPY radius-supervisor.py /usr/local/bin/radius-supervisor.py
RUN chmod 0644 /usr/local/bin/radius-supervisor.py && python3 -m py_compile /usr/local/bin/radius-supervisor.py \
    && python3 -c "import runpy; runpy.run_path('/usr/local/bin/radius-supervisor.py')"
COPY eap-policy.py /usr/local/bin/eap-policy.py
RUN chmod 0644 /usr/local/bin/eap-policy.py && python3 /usr/local/bin/eap-policy.py
COPY eap-lab.py /usr/local/bin/eap-lab.py
RUN chmod 0644 /usr/local/bin/eap-lab.py && python3 -m py_compile /usr/local/bin/eap-lab.py \
    && python3 -c "import runpy; runpy.run_path('/usr/local/bin/eap-lab.py')" \
    && command -v eapol_test
COPY peap-lab.py /usr/local/bin/peap-lab.py
RUN chmod 0644 /usr/local/bin/peap-lab.py && python3 -m py_compile /usr/local/bin/peap-lab.py \
    && python3 -c "import runpy; runpy.run_path('/usr/local/bin/peap-lab.py')"
ENTRYPOINT ["/usr/local/bin/validate"]
