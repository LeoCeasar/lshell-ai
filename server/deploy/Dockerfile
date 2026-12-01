FROM python:3.12-slim

WORKDIR /opt/dss-build
COPY shared /opt/dss-build/shared
COPY server /opt/dss-build/server
RUN python -m pip install --no-cache-dir ./shared ./server \
    && cd / \
    && rm -rf /opt/dss-build

WORKDIR /
USER 101:101
ENTRYPOINT ["dss-server"]
CMD ["serve"]
