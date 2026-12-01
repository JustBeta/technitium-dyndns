FROM python:3.12-slim
RUN pip install --no-cache-dir flask requests gunicorn cryptography
WORKDIR /app
COPY app.py .
EXPOSE 8080
CMD ["gunicorn", "-b", "0.0.0.0:8080", "-w", "1", "--threads", "4", "app:app"]
