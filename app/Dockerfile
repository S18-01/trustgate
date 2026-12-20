# Pin the base image by digest so the build input is immutable:
#   docker buildx imagetools inspect python:3.12-slim   (copy the index digest)
# then change the line below to: FROM python:3.12-slim@sha256:<digest>
FROM python:3.12-slim

RUN useradd --uid 10001 --no-create-home appuser
WORKDIR /app
COPY server.py .
COPY models/ ./models/
USER 10001
EXPOSE 8080
ENTRYPOINT ["python", "server.py"]
