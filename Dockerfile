FROM node:26-slim AS dashboard
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
COPY shared/ /build/shared/
RUN npm run build

FROM node:26-slim AS showcase
WORKDIR /build/showcase
COPY showcase/package.json showcase/package-lock.json ./
RUN npm ci
COPY showcase/ ./
COPY shared/ /build/shared/
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY api.py accounts.py review.py security_rules.py vulnerability_scanner.py multi_scan.py native_static_scan.py js_static_scan.cjs ./
COPY --from=dashboard /usr/local/bin/node /usr/local/bin/node
COPY --from=dashboard /build/frontend/package.json ./frontend/package.json
COPY --from=dashboard /build/frontend/node_modules ./frontend/node_modules
COPY --from=dashboard /build/frontend/dist ./frontend/dist
COPY --from=showcase /build/showcase/dist ./showcase/dist
ENV VULNTRIAGE_SCAN_ROOT=/workspace
ENV VULNTRIAGE_AUTH_DB=/data/accounts.sqlite3
RUN mkdir /workspace /data && chown 65534:65534 /data
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/*
USER 65534:65534
EXPOSE 8000
CMD ["python", "-B", "-m", "uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
