FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SESSION_EXPIRES_IN_MINUTES=1

WORKDIR /app

COPY crypto_common ./crypto_common
COPY server/requirements.txt ./server/requirements.txt
RUN pip install ./crypto_common -r server/requirements.txt

COPY server ./server

RUN useradd --create-home appuser
USER appuser

EXPOSE 8000

CMD ["uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8000"]
