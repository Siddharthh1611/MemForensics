FROM python:3.10-buster

ENV DEBIAN_FRONTEND=noninteractive

# Fix archived Debian repos
RUN sed -i 's|deb.debian.org|archive.debian.org|g' /etc/apt/sources.list && \
    sed -i 's|security.debian.org|archive.debian.org|g' /etc/apt/sources.list && \
    echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99no-check-valid

# Install dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    python2 \
    python-dev \
    python3-venv \
    build-essential \
    git \
    wget \
    curl \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

RUN python3 -m venv /opt/vol3env && \
    /opt/vol3env/bin/pip install --upgrade pip && \
    /opt/vol3env/bin/pip install volatility3

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]