FROM python:3.12-slim
WORKDIR /probe
COPY probe.py .
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "probe.py"]
CMD ["baseline"]
