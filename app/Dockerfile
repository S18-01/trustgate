# Minimal, shell-less base (Wolfi/Chainguard): no perl, util-linux, ncurses or
# other OS packages the service never uses. On python:3.12-slim the vulnerability
# gate reported 63 critical/high findings (22 unique CVEs) in such packages, none
# fixable upstream; this base removes the packages instead of excepting them.
# Pin by digest for an immutable input:
#   docker buildx imagetools inspect cgr.dev/chainguard/python:latest
FROM cgr.dev/chainguard/python:latest

WORKDIR /app
COPY server.py .
COPY models/ ./models/
USER 65532
EXPOSE 8080
ENTRYPOINT ["python", "server.py"]
