FROM python:3.12.7-slim@sha256:60d9996b6a8a3689d36db740b49f4327be3be09a21122bd02fb8895abb38b50d

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY .kintsugi ./.kintsugi

RUN pip install --no-cache-dir --no-deps -e . && kintsugi init

ENTRYPOINT ["kintsugi", "mcp"]
