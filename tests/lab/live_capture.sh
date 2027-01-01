#!/bin/sh
# T046 live-capture lab, agreed with tolba-security:
#   one container, --network none (loopback only: nobody's real traffic exists there),
#   container root with ONLY CAP_NET_RAW, no-new-privileges, pids limit, read-only rootfs,
#   pcap in a tmpfs, default seccomp, read-only source mount, removed after the run.
# Traffic is synthetic: a tiny HTTP server and client on 127.0.0.1 inside the container.
#
#   tests/lab/live_capture.sh WHEEL_DIR      # WHEEL_DIR: wheels matching requirements-ci.txt
set -eu
WHEELS=${1:?usage: live_capture.sh WHEEL_DIR}
REPO=$(cd "$(dirname "$0")/../.." && pwd)
TAG=pktveil-lab:local
CTX=$(mktemp -d)
trap 'rm -rf "$CTX"' EXIT
cp -r "$WHEELS" "$CTX/wheels"
cp "$REPO/requirements-ci.txt" "$CTX/"
docker build --network none -q -t "$TAG" -f "$REPO/tests/lab/Dockerfile" "$CTX" >/dev/null
rc=0
timeout 300 docker run --rm --network none --memory 1g --pids-limit 128 \
  --cap-drop ALL --cap-add NET_RAW --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,size=64m -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -e PYTHONPATH=/src/src -v "$REPO":/src:ro -w /tmp "$TAG" sh -c '
python -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
# keep requests going for ~15 s so a slow scapy start still sees traffic (reviewer nit)
( sleep 1; python -c "
import time, urllib.request as u
end = time.time() + 15
while time.time() < end:
    try:
        u.urlopen(\"http://127.0.0.1:8080/\", timeout=2).read()
    except OSError:
        pass  # server not listening yet: keep trying (reviewer note)
    time.sleep(0.3)
" ) &
python -m pktveil capture -i lo -c 60 -d 20 -w /tmp/live.pcapng --engine scapy
echo "capture_rc=$?"
ls -l /tmp/live.pcapng
python -m pktveil analyze /tmp/live.pcapng --json > /tmp/out.json
python - <<PY
import json
d = json.load(open("/tmp/out.json"))
s = d["summary"]
print("packets", s["packets"], "flows", s["flows"], "protocols", sorted(s["protocols"]))
print("findings", [f["title"] for f in d["findings"]["findings"]])
assert s["packets"] > 0 and "127.0.0.1" not in json.dumps(d)
print("LAB PASS")
PY
' || rc=$?
docker rmi -f "$TAG" >/dev/null 2>&1 || true
exit $rc
