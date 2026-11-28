FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3-fastapi python3-uvicorn ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home app && install -d -m 0700 -o app -g app /data
WORKDIR /app
COPY . /app
USER 10001
EXPOSE 8080
CMD ["python3", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
