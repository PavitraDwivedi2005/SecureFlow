# Vulnerable Dockerfile for testing Container Security Scanner
FROM ubuntu:18.04

# Hardcoded secret in ENV
ENV DB_PASSWORD="super_secret_database_password_987!"

# Copy source
COPY . /app
WORKDIR /app

# Run app (No USER instruction - runs as root by default)
CMD ["python", "app.py"]
