# PROTOTYPE (#464) lab image: lab Relay/Endpoint binary, sshd, socat, nftables, netem.
# Build from the repo root: docker build -f examples/endpoint_link_prototype/lab/Dockerfile -t elp464-lab .
FROM rust:1.95-trixie AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY benches ./benches
COPY examples/endpoint_link_prototype/*.rs ./examples/endpoint_link_prototype/
RUN \
    RUNEWARP_BUILD_COMMIT=0000000000000000000000000000000000000000 CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    cargo build --release -j 4 --example endpoint_link_prototype \
    && cp target/release/examples/endpoint_link_prototype /elp

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 nftables ethtool socat openssh-server openssh-client procps iputils-ping ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd /root/.ssh && ssh-keygen -A \
    && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 \
    && cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys
COPY --from=builder /elp /usr/local/bin/elp
RUN mkdir -p /lab && cd /lab && elp keygen relay.pem > relay.id && elp keygen dest.pem > dest.id \
    && elp keygen caller.pem > caller.id && elp keygen caller2.pem > caller2.id && elp keygen other.pem > other.id
CMD ["sleep", "infinity"]
