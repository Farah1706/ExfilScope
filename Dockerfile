FROM python:3.13-slim@sha256:2d44738ebf4ce5f63b9d9ea871e9c7cfdc0426f7b0c97cac915fd88ded1d86bb
WORKDIR /app
COPY pyproject.toml requirements.lock README.md ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock
COPY src ./src
COPY deploy ./deploy
RUN python -m pip install --no-build-isolation --no-deps . \
    && groupadd -g 10000 evidence \
    && useradd -u 10001 -g 10000 runtime \
    && useradd -u 10002 -g 10000 monitor \
    && useradd -u 10003 -g 10000 verifier
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app
USER 10001:10000
CMD ["python", "-m", "uvicorn", "exfilscope.api:app_from_env", "--factory", "--host", "0.0.0.0", "--port", "8081", "--no-access-log", "--log-level", "error"]
