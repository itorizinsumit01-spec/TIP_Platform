# syntax=docker/dockerfile:1
FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN ESBUILD=./node_modules/.bin/esbuild sh build.sh

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TIP_DATA_DIR=/data
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client curl \
    && rm -rf /var/lib/apt/lists/* && useradd -r -u 10001 -m tip && mkdir /data && chown tip /data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY tip ./tip
COPY --from=ui /tip/static ./tip/static
USER tip
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD curl -fs http://127.0.0.1:8000/readyz || exit 1
ENTRYPOINT ["python", "-m", "tip"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000", "--no-collectors"]
