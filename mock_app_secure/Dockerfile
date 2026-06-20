# Secure Dockerfile adhering to DevSecOps standards
FROM python:3.11-slim

# Install system utilities & configure non-root user
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r appgroup && useradd -r -g appgroup appuser

# Set working directory
WORKDIR /app

# Copy application files
COPY --chown=appuser:appgroup . /app

# Switch context to non-root user
USER appuser

# Healthcheck configuration
HEALTHCHECK --interval=30s --timeout=5s --start-period=3s --retries=3 \
  CMD curl -f http://localhost:8080/ || exit 1

# Execute safe script
CMD ["python", "app.py"]
