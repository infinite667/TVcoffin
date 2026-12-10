#!/bin/bash
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

CONTAINER_NAME="tvcoffin-vuln"
IMAGE_NAME="tvcoffin-vuln:lab"
DEB_PATH="$(dirname "$0")/teamviewer_15.84.6_amd64.deb"

if [ ! -f "$DEB_PATH" ]; then
    echo -e "${RED}[-] TeamViewer 15.84.6 .deb not found at $DEB_PATH${NC}"
    echo -e "${YELLOW}[*] Download from: https://dl.teamviewer.com/download/linux/version_15x/teamviewer_15.84.6_amd64.deb${NC}"
    exit 1
fi

echo -e "${GREEN}[+] Building vulnerable TeamViewer container${NC}"

docker rm -f "$CONTAINER_NAME" 2>/dev/null || true

DOCKERFILE=$(mktemp)
cat > "$DOCKERFILE" << 'DOCKER_EOF'
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    libc6 libdbus-1-3 libexpat1 libfontconfig1 libfreetype6 \
    libglib2.0-0 libgl1 libice6 libnspr4 libnss3 libsm6 \
    libx11-6 libx11-xcb1 libxcb1 libxcb-glx0 libxcb-icccm4 \
    libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render0 \
    libxcb-render-util0 libxcb-shape0 libxcb-shm0 libxcb-sync1 \
    libxcb-xfixes0 libxcb-xinerama0 libxcb-xkb1 libxcomposite1 \
    libxcursor1 libxdamage1 libxext6 libxfixes3 libxi6 \
    libxkbcommon0 libxkbcommon-x11-0 libxrandr2 libxrender1 \
    libxtst6 zlib1g policykit-1 \
    dbus iproute2 python3 gdb strace procps net-tools socat iptables \
    && rm -rf /var/lib/apt/lists/*

COPY teamviewer_15.84.6_amd64.deb /tmp/teamviewer.deb
RUN dpkg -i /tmp/teamviewer.deb 2>&1; apt-get install -f -y 2>/dev/null; \
    dpkg -i /tmp/teamviewer.deb && rm /tmp/teamviewer.deb

EXPOSE 5938 15939

RUN mkdir -p /var/run/dbus /var/log/teamviewer15 /etc/teamviewer

CMD ["bash", "-c", "\
    rm -f /var/run/dbus/pid && \
    dbus-daemon --system --fork --address=unix:path=/var/run/dbus/system_bus_socket && \
    LD_LIBRARY_PATH=/opt/teamviewer/tv_bin/lib /opt/teamviewer/tv_bin/_teamviewerd & \
    sleep 3 && \
    socat TCP-LISTEN:15939,bind=0.0.0.0,fork,reuseaddr TCP:127.0.0.1:5939 & \
    sleep infinity"]
DOCKER_EOF

docker build -t "$IMAGE_NAME" -f "$DOCKERFILE" \
    --build-arg BUILDKIT_INLINE_CACHE=1 \
    "$(dirname "$DEB_PATH")" 2>&1 | tail -5

rm -f "$DOCKERFILE"

echo -e "${GREEN}[+] Starting container${NC}"
docker run -d \
    --name "$CONTAINER_NAME" \
    --privileged \
    --init \
    --sysctl net.ipv4.ip_forward=1 \
    -p 5938:5938 \
    -p 5939:15939 \
    "$IMAGE_NAME"

sleep 5

CONTAINER_IP=$(docker inspect -f '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CONTAINER_NAME")

echo -e "${GREEN}[+] Checking teamviewerd${NC}"
if docker exec "$CONTAINER_NAME" pgrep -f _teamviewerd > /dev/null 2>&1; then
    PID=$(docker exec "$CONTAINER_NAME" pgrep -f _teamviewerd | head -1)
    echo -e "${GREEN}[+] teamviewerd running (PID $PID)${NC}"
else
    echo -e "${YELLOW}[*] Starting teamviewerd manually${NC}"
    docker exec -d "$CONTAINER_NAME" bash -c "\
        rm -f /var/run/dbus/pid && \
        dbus-daemon --system --fork --address=unix:path=/var/run/dbus/system_bus_socket 2>/dev/null; \
        LD_LIBRARY_PATH=/opt/teamviewer/tv_bin/lib /opt/teamviewer/tv_bin/_teamviewerd"
    sleep 3
    PID=$(docker exec "$CONTAINER_NAME" pgrep -f _teamviewerd | head -1)
    echo -e "${GREEN}[+] teamviewerd running (PID $PID)${NC}"
fi

echo ""
echo -e "${GREEN}[+] Lab ready${NC}"
echo -e "  Container:  $CONTAINER_NAME"
echo -e "  IP:         $CONTAINER_IP"
echo -e "  Port 5938:  TeamViewer protocol (mapped to host)"
echo -e "  Port 5939:  IPC (mapped to host via socat)"
echo -e "  Version:    TeamViewer 15.84.6 (vulnerable)"
echo ""
echo -e "${YELLOW}[*] Exploit usage:${NC}"
echo -e "  # IPC mode (from host, through forwarded port)"
echo -e "  python3 tvcoffin.py --ipc --cmd 'id'"
echo ""
echo -e "  # IPC mode (target container IP directly)"
echo -e "  python3 tvcoffin.py --ipc -t $CONTAINER_IP --cmd 'id'"
echo ""
echo -e "  # MitM router mode"
echo -e "  python3 tvcoffin.py --router --crash"
echo ""
echo -e "${YELLOW}[*] Disable ASLR inside container:${NC}"
echo -e "  docker exec $CONTAINER_NAME bash -c 'echo 0 > /proc/sys/kernel/randomize_va_space'"