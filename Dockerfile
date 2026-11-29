FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY sov_client ./sov_client
RUN pip install --no-cache-dir --no-deps .
EXPOSE 28799
ENTRYPOINT ["python3", "-m", "sov_client.cli"]
