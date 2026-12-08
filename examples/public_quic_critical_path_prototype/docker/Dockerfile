# PROTOTYPE (#180) lab image: lab Relay/Endpoint binary, Caddy (quic-go), Chromium, nftables.
# Build from the repo root: docker build -f examples/public_quic_critical_path_prototype/docker/Dockerfile .
FROM rust:1.95-trixie AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY benches ./benches
COPY examples/public_quic_critical_path_prototype/*.rs ./examples/public_quic_critical_path_prototype/
RUN RUNEWARP_BUILD_COMMIT=bf88870aeb5ad9bd511350ab39ac828fdf79aac1 CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    cargo build --release -j 3 --example public_quic_critical_path_prototype \
    && cp target/release/examples/public_quic_critical_path_prototype /pq180

FROM caddy:2.11.9 AS caddy

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium iproute2 nftables tcpdump ethtool openssl libnss3-tools procps ca-certificates iputils-ping \
    && rm -rf /var/lib/apt/lists/*
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy
COPY --from=builder /pq180 /usr/local/bin/pq180
COPY examples/public_quic_critical_path_prototype/docker/www /lab/www
RUN head -c 1024 /dev/urandom > /lab/www/small.txt \
    && head -c 1048576 /dev/urandom > /lab/www/mid.bin \
    && head -c 104857600 /dev/urandom > /lab/www/big.bin \
    && pq180 certs /lab/certs relay.lab.test page.lab.test a.lab.test b.lab.test c1.lab.test c2.lab.test c3.lab.test c4.lab.test c5.lab.test c6.lab.test c7.lab.test c8.lab.test
# Re-issue the public leaf certs (same key, so the SPKI pin still matches) from a lab CA that
# Chrome trusts through its NSS DB, so Alt-Svc QUIC works without forced origins.
RUN cd /lab/certs \
    && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 30 \
         -subj "/CN=pq180 lab CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    && for h in page a b c1 c2 c3 c4 c5 c6 c7 c8; do \
         printf "subjectAltName=DNS:$h.lab.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n" > ext.cnf \
         && openssl req -new -key pub.key -subj "/CN=$h.lab.test" -out leaf.csr \
         && openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext.cnf -out $h.lab.test.pem; \
       done \
    && mkdir -p /root/.pki/nssdb && certutil -d sql:/root/.pki/nssdb -N --empty-password \
    && certutil -d sql:/root/.pki/nssdb -A -t "C,," -n pq180-lab-ca -i ca.pem
CMD ["sleep", "infinity"]
