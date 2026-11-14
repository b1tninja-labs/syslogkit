"""Run util-linux logger against local UDP and TCP listeners and record the bytes it sends (WSL)."""

# ruff: noqa: S603, S607 - a capture tool run by hand: fixed arguments, WSL, output to stderr
import json
import socket
import subprocess
import sys
import threading

CASES = [
    ("udp-default", "udp", ["--rfc5424", "-t", "capture", "hello from logger"]),
    (
        "udp-sd",
        "udp",
        [
            "--rfc5424",
            "--msgid",
            "ID47",
            "--sd-id",
            "exampleSDID@32473",
            "--sd-param",
            'iut="3"',
            "--sd-param",
            'eventSource="Application"',
            "-t",
            "capture",
            "an event",
        ],
    ),
    ("udp-utf8", "udp", ["--rfc5424", "-t", "capture", "café ✓"]),
    ("udp-notime", "udp", ["--rfc5424=notime,notq", "-t", "capture", "no timestamp"]),
    ("tcp-default", "tcp", ["--rfc5424", "-T", "-t", "capture", "hello over tcp"]),
]


def listen(kind):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(3)
    if kind == "tcp":
        sock.listen(4)
    return sock


def collect(kind, sock, out):
    try:
        if kind == "udp":
            while True:
                data, _ = sock.recvfrom(65535)
                out.append(data)
        else:
            conn, _ = sock.accept()
            conn.settimeout(2)
            buf = b""
            try:
                while True:
                    chunk = conn.recv(65535)
                    if not chunk:
                        break
                    buf += chunk
            except TimeoutError:
                pass
            out.append(buf)
    except TimeoutError:
        pass


results = {}
for name, kind, args in CASES:
    sock = listen(kind)
    port = sock.getsockname()[1]
    out = []
    thread = threading.Thread(target=collect, args=(kind, sock, out))
    thread.start()
    subprocess.run(["logger", "-n", "127.0.0.1", "-P", str(port), *args], check=True)
    thread.join()
    sock.close()
    results[name] = {"transport": kind, "args": args, "bytes": [b.hex() for b in out]}
    print(name, list(out), file=sys.stderr)
json.dump(results, sys.stdout, indent=1)
