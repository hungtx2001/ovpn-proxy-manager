FROM python:3.11-slim

WORKDIR /app

COPY app.py ovpn.py store.py docker_api.py ./
COPY static ./static

# Runs as root because it needs the Docker socket (root-equivalent by design).
ENV DATA_DIR=/data/profiles \
    MANAGER_HOST=127.0.0.1 \
    MANAGER_PORT=18080 \
    PYTHONUNBUFFERED=1

EXPOSE 18080

CMD ["python3", "-u", "app.py"]
