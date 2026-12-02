FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
ENV SAN="DNS:padrao.invalido"
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN find /app -type f \( -name "*.sh" -o -name "*.cnf" \) -exec sed -i 's/\r$//' {} + \
    && chmod +x /app/scripts/*.sh