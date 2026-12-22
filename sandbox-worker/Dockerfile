FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

RUN apt-get update && apt-get install -y --no-install-recommends libzbar0 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN python3 -m pip install --no-cache-dir playwright==1.49.0 fastapi uvicorn pydantic httpx dnspython python-whois beautifulsoup4 pillow pyzbar "qrcode[pil]"

COPY collector.py mock_scam_server.py ssrf_guard.py /app/
RUN mkdir -p /app/evidence_store

EXPOSE 8001 9090
CMD ["python3", "-u", "-m", "uvicorn", "collector:app", "--host", "0.0.0.0", "--port", "8001"]