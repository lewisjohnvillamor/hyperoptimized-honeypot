# The sensor as a container: one static binary on an empty base image, running
# as an unprivileged user. See "Container" in the README.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked --bin observer --bin status && mkdir -p /out/data

FROM scratch
COPY --from=build /src/target/release/observer /src/target/release/status /
COPY LICENSE /LICENSE
COPY deploy/container.conf /etc/sentinelpot/observer.conf
COPY --from=build --chown=65534:65534 /out/data /var/lib/sentinelpot
USER 65534:65534
VOLUME /var/lib/sentinelpot
ENTRYPOINT ["/observer"]
CMD ["--config", "/etc/sentinelpot/observer.conf"]
