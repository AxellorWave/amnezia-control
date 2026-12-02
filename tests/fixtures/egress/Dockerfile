FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 iproute2 iptables iputils-ping procps nftables && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "300"]
