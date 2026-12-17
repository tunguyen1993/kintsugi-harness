FROM python:3.15.3-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY .kintsugi ./.kintsugi

RUN pip install --no-cache-dir --no-deps -e . && kintsugi init

ENTRYPOINT ["kintsugi", "mcp"]
