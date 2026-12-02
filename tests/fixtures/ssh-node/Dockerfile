FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 openssh-server sudo iproute2 nftables iptables procps && rm -rf /var/lib/apt/lists/*
COPY docker /usr/local/bin/docker
RUN chmod 755 /usr/local/bin/docker && mkdir -p /run/sshd /root/.ssh && chmod 700 /root/.ssh && usermod -p '*' root
RUN python3 -c "from pathlib import Path; import uuid; Path('/etc/machine-id').write_text(uuid.uuid4().hex)"
CMD ["/bin/sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e"]
