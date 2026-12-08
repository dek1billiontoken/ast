# AST — Attack Surface Testbed (deliberately vulnerable; LOCAL USE ONLY)
FROM rust:1-slim AS build
WORKDIR /app
# system deps: iputils-ping so command-injection via /api/ping behaves realistically
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config iputils-ping ca-certificates && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    iputils-ping ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/target/release/ast /usr/local/bin/ast
COPY public ./public
COPY .env.bak ./.env.bak
RUN mkdir -p data logs public/uploads
ENV PORT=3000
EXPOSE 3000
CMD ["ast"]
