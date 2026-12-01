FROM ubuntu:24.04

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        openssh-client openssh-server procps sudo python3-pip python3-setuptools \
        python3-wheel python3-pyparsing python3-pytest python3-yaml \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub

WORKDIR /src
ENV PYTHONPATH=/src/client/src:/src/shared/src
COPY . .
RUN python3 -m pip install --break-system-packages --no-build-isolation --no-deps . \
    && python3 -m pip install --break-system-packages 'cryptography>=44,<50' \
    && command -v lshell \
    && install -m 0644 tests/e2e/lshell.conf /etc/lshell.conf

ENTRYPOINT ["/bin/sh", "/src/tests/e2e/start-sshd.sh"]
CMD ["python3", "-m", "pytest", "-q", "tests/e2e", "client/tests/test_shell_integration.py", "client/tests/test_broker.py", "client/tests/test_guard.py", "client/tests/test_execution_log.py", "client/tests/test_handlers.py"]
