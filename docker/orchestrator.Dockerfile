FROM python:3.11-slim

# Narzędzia systemowe
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    git \
    jq \
    hydra \
    nmap \
    sqlmap \
    chromium \
    chromium-driver \
    nodejs \
    npm \
    unzip \
    fonts-dejavu \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

# Node tools dla Web Vitals, autocannon, observatory
ENV PUPPETEER_SKIP_CHROMIUM_DOWNLOAD=true
ENV PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium
ENV NODE_PATH=/usr/local/lib/node_modules

RUN npm install -g \
    pnpm \
    puppeteer-core \
    lighthouse \
    autocannon \
    observatory-cli \
    snyk \
    @cyclonedx/cyclonedx-npm \
    @lhci/cli

# OSV-Scanner (Go binary) — najnowszy SCA z Google
RUN curl -sL https://github.com/google/osv-scanner/releases/download/v1.9.2/osv-scanner_linux_amd64 \
    -o /usr/local/bin/osv-scanner \
    && chmod +x /usr/local/bin/osv-scanner

# ffuf
RUN curl -sL https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz \
    | tar -xzC /usr/local/bin/ ffuf

# nuclei (template-based scanner)
RUN curl -sL https://github.com/projectdiscovery/nuclei/releases/download/v3.3.5/nuclei_3.3.5_linux_amd64.zip \
    -o /tmp/nuclei.zip \
    && unzip /tmp/nuclei.zip -d /usr/local/bin/ \
    && rm /tmp/nuclei.zip && chmod +x /usr/local/bin/nuclei

# Python dependencies
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

WORKDIR /orchestrator
