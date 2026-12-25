FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

# uvicorn con HTTPS si SERVER_TLS=true (app/serve.py). Sin --reload: eso es
# solo para desarrollo (docker-compose.dev.yml).
CMD ["python", "-m", "app.serve"]
