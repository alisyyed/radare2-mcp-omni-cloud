FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates radare2 binutils file && rm -rf /var/lib/apt/lists/*
COPY . /app
RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; fi
ENV PORT=8787
EXPOSE 8787
CMD ["sh", "-c", "python3 cloud_mcp_server.py --host 0.0.0.0 --port ${PORT:-8787}"]
