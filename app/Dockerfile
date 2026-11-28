FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3-fastapi python3-uvicorn ca-certificates openssl python3-cryptography \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home app && install -d -m 0700 -o app -g app /data /keys
WORKDIR /app
COPY . /app
# Normalize source permissions regardless of the host checkout umask.
RUN find /app -type d -exec chmod 0755 {} + \
    && find /app -type f -exec chmod 0644 {} +
ENV PYTHONDONTWRITEBYTECODE=1
USER 10001
# Check the application as the runtime user, without touching persistent data.
RUN python3 -c "import main; from local_users import hash_password; hash_password('SyntheticBuildCheck2026'); [(main.STATIC / f).read_bytes() for f in ('index.html', 'app.js', 'style.css')]"
EXPOSE 8080
CMD ["python3", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
