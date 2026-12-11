FROM node:22-slim AS frontend-build
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
ARG SECVANTA_WITH_ML=1
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt requirements-ml.txt ./
RUN case "$SECVANTA_WITH_ML" in \
      1) pip install --no-cache-dir -r requirements-ml.txt ;; \
      0) pip install --no-cache-dir -r requirements.txt ;; \
      *) echo "SECVANTA_WITH_ML must be 0 or 1" >&2; exit 1 ;; \
    esac
COPY . ./
COPY --from=frontend-build /build/frontend/dist ./frontend/dist
RUN mkdir -p /app/data /app/live-logs && chown -R 10001:10001 /app/data /app/live-logs
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
