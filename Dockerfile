FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates binutils file && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://api.github.com/repos/radareorg/radare2/releases/latest | grep -Eo 'https://[^"]*radare2_[^"]*_amd64\.deb' | head -n 1 > /tmp/r2_url.txt || true
RUN if [ -s /tmp/r2_url.txt ]; then curl -fsSL "$(cat /tmp/r2_url.txt)" -o /tmp/r2.deb && (dpkg -i /tmp/r2.deb || (apt-get update && apt-get install -fy && rm -rf /var/lib/apt/lists/*)); fi || true
COPY . /app
RUN if [ -f requirements.txt ]; then pip install --no-cache-dir -r requirements.txt; fi
ENV PORT=8787
EXPOSE 8787
CMD ["sh", "-c", "python3 radare2_mcp_cloud_launcher.py --port ${PORT:-8787}"]
