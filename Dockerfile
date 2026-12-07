FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY sandbox_target ./sandbox_target
COPY engine ./engine
COPY mcp_server ./mcp_server
COPY agent ./agent
COPY web_app ./web_app
COPY security_samples ./security_samples
COPY tests ./tests
COPY pyproject.toml ./

# Run as non-root user (Security-by-Design)
RUN useradd --create-home --shell /bin/bash aegis && chown -R aegis:aegis /app
USER aegis

EXPOSE 8080
CMD ["uvicorn", "web_app.server:app", "--host", "0.0.0.0", "--port", "8080"]
