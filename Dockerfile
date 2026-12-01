FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# 先装依赖再拷数据，利用构建缓存
COPY pyproject.toml README.md ./
COPY icsaudit ./icsaudit
RUN pip install .

COPY data ./data
COPY samples ./samples

ENV ICSAUDIT_DATA_DIR=/app/data \
    ICSAUDIT_SAMPLES_DIR=/app/samples

ENV ICSAUDIT_DATA_DIR=/app/data \
    ICSAUDIT_SAMPLES_DIR=/app/samples \
    ICSAUDIT_DB=/app/var/icsaudit.db

# 非 root 运行；var 目录用于 SQLite（项目与测评历史）
RUN mkdir -p /app/var \
    && useradd --create-home --uid 10001 app \
    && chown -R app:app /app
USER app

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health',timeout=4).status==200 else 1)"

CMD ["uvicorn", "icsaudit.api:app", "--host", "0.0.0.0", "--port", "8000"]
