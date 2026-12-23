FROM python:3.12-alpine

WORKDIR /app
COPY server.py /app/server.py
USER 0:0
ENTRYPOINT ["python3", "-u", "/app/server.py"]
