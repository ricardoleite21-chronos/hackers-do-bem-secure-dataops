FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt constraints.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY --chown=10001:10001 . .
USER 10001:10001
RUN python -m src.pipeline
EXPOSE 8501 8000
CMD ["python","-m","uvicorn","dashboard.app:app","--host","0.0.0.0","--port","8501"]
