FROM python:3.12-slim AS base

# WeasyPrint system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf2.0-0 \
    libffi-dev \
    libcairo2 \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml .
COPY src/ src/

RUN pip install --no-cache-dir .

RUN mkdir -p /app/data

EXPOSE 8000

ENV BURP_REPORT_DATA_DIR=/app/data
ENV BURP_REPORT_HOST=0.0.0.0
ENV BURP_REPORT_PORT=8000

CMD ["burp-report", "serve", "--host", "0.0.0.0", "--port", "8000"]
