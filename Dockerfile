FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY it_admin_mcp ./it_admin_mcp
RUN pip install --no-cache-dir .

# Run as a non-root user
RUN useradd --create-home --uid 10001 app
USER 10001

# MCP over stdio: start with `docker run -i`
ENTRYPOINT ["it-admin-mcp"]
