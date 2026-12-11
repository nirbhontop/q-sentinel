# syntax=docker/dockerfile:1
FROM rust:1.100-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY configs ./configs
RUN cargo build --release -p qs-cli -p qs-mcp

FROM python:3.12-slim
RUN useradd --create-home --uid 10001 sentinel
WORKDIR /app
COPY --from=builder /src/target/release/q-sentinel /usr/local/bin/q-sentinel
COPY --from=builder /src/target/release/q-sentinel-mcp /usr/local/bin/q-sentinel-mcp
COPY python/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY python ./python
COPY configs ./configs
RUN mkdir -p /work && chown -R sentinel:sentinel /app /work
USER sentinel
ENV PYTHONPATH=/app/python
WORKDIR /work
ENTRYPOINT ["q-sentinel"]
CMD ["benchmark", "--format", "both"]
