FROM python:3.12-slim
WORKDIR /app
COPY exposure/ /app/exposure/
ENV DATA_DIR=/data PORT=8080 PYTHONUNBUFFERED=1
RUN mkdir -p /data
VOLUME /data
CMD ["python", "-m", "exposure.server"]
