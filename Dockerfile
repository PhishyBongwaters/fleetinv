# fleetinv server — production image.
# Multi-stage: Rust builds the server, Node builds the web UI, the
# final image carries only the server binary + built UI. No Rust or
# Node on the host running it — Docker only.
FROM rust:1-bookworm AS rust-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY common ./common
COPY server ./server
COPY agent ./agent
RUN cargo build --release -p fleetinv-server

FROM node:22-bookworm-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
RUN npm run build

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --home-dir /var/lib/fleetinv fleetinv
COPY --from=rust-builder /src/target/release/fleetinv-server /usr/local/bin/fleetinv-server
COPY --from=web-builder /src/web/dist /opt/fleetinv/web/dist
RUN chown -R fleetinv:fleetinv /opt/fleetinv/web/dist
USER fleetinv
WORKDIR /var/lib/fleetinv
VOLUME /var/lib/fleetinv
EXPOSE 8443
# All settings come from the environment (see server.env.example):
# FLEETINV_ADDR, FLEETINV_DATA_DIR, FLEETINV_ADMIN_PASSWORD,
# FLEETINV_SERVER_SANS, FLEETINV_WEB_DIR.
ENV FLEETINV_DATA_DIR=/var/lib/fleetinv \
    FLEETINV_ADDR=0.0.0.0:8443 \
    FLEETINV_WEB_DIR=/opt/fleetinv/web/dist
ENTRYPOINT ["fleetinv-server"]
