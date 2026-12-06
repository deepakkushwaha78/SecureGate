FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml requirements.lock ./
COPY app ./app
RUN pip install --no-cache-dir -c requirements.lock . && useradd --uid 10001 --create-home securegate \
    && mkdir -p /var/lib/securegate/recordings \
    && chown securegate:securegate /var/lib/securegate/recordings \
    && chmod 700 /var/lib/securegate/recordings
COPY alembic.ini ./
COPY migrations ./migrations
USER securegate
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --ws-max-size 65536 --no-access-log --log-level warning"]
