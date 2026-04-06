FROM python:3.11-alpine

WORKDIR /app

RUN apk add --no-cache \
    libpcap-dev \
    gcc \
    musl-dev \
    postgresql-dev

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

CMD ["python", "main.py"]
