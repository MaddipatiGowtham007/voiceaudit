ARG PYTHON_IMAGE=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PYTHONPATH=/app/src

WORKDIR /app
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin app

COPY pyproject.toml README.md ./
COPY config ./config
COPY src ./src
COPY tests ./tests
COPY scripts ./scripts

# The image only builds if the full test suite passes inside it.
RUN python -m unittest discover -s tests -t . \
 && mkdir -p /app/out && chown -R app:app /app/out

USER app
ENTRYPOINT ["python", "-m", "voiceaudit"]
CMD ["demo", "--out", "/app/out", "--workers", "2"]
