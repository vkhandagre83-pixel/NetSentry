# NetSentry lab image.
#
# NOTE (important): Windows host par Docker container ko host ka Npcap capture
# nahi milta. Container-based capture sirf Linux host + --net=host ke saath
# kaam karta hai. Windows par native run recommended hai (see README).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 tcpdump curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt pyproject.toml README.md ./
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY src ./src
COPY config ./config
COPY run_netsentry.py ./
RUN pip install -e .

RUN mkdir -p data logs models

EXPOSE 8000 8501

CMD ["python", "run_netsentry.py", "run"]
