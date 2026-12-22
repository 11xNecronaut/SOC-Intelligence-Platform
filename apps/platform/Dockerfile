FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY aegis_soc ./aegis_soc
EXPOSE 8000
CMD ["uvicorn", "aegis_soc.main:app", "--host", "0.0.0.0", "--port", "8000"]
