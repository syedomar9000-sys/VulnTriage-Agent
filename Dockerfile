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
COPY api.py accounts.py review.py security_rules.py vulnerability_scanner.py ./
COPY --from=dashboard /build/frontend/dist ./frontend/dist
COPY --from=showcase /build/showcase/dist ./showcase/dist
ENV VULNTRIAGE_SCAN_ROOT=/workspace
ENV VULNTRIAGE_AUTH_DB=/data/accounts.sqlite3
RUN mkdir /workspace /data && chown 65534:65534 /data
USER 65534:65534
EXPOSE 8000
CMD ["python", "-B", "-m", "uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"]
