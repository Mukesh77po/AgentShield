# Multi-stage build: compile the React frontend, then serve it from FastAPI.
FROM node:22-alpine AS web

WORKDIR /web
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8000 \
    RELOAD=0

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend ./backend
COPY eval ./eval
COPY serve.py ./
COPY --from=web /web/dist ./frontend/dist

EXPOSE 8000
CMD ["python", "serve.py"]
