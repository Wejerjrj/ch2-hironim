FROM python:3.12-slim
WORKDIR /app
COPY . .
ENV PYTHONUNBUFFERED=1
# Each service in compose.yaml picks its own program, e.g. ["python", "bank.py"].
CMD ["python", "bank.py"]
