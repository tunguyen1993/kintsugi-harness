FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY .kintsugi ./.kintsugi

RUN pip install --no-cache-dir --no-deps -e . && kintsugi init

ENTRYPOINT ["kintsugi", "mcp"]
