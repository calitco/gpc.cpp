#!/usr/bin/env python3
"""A fake GlobalProtect gateway for integration tests.

Serves the HTTPS API and the SSL tunnel. Inside the tunnel, TUNNEL_PEER answers
pings and is the VPN's DNS server, which knows INTRANET_NAME. Standard library
only; see tests/integration/README.md.

SIGUSR1 drops every tunnel and rejects the cookie from then on, as a gateway
ending the session would. After SIGUSR2, tunnel requests are never answered.
"""
import argparse
import http.server
import signal
import socket
import socketserver
import ssl
import struct
import sys
import threading
import urllib.parse

USER, PASSWORD = "alice", "secret123"
AUTHCOOKIE = "0123456789abcdef0123456789abcdef"
CLIENT_IP, TUNNEL_PEER = "10.9.8.7", "10.9.8.1"
INTRANET_NAME = "intranet.corp.example"
MAGIC = 0x1A2B3C4D

revoked = threading.Event()
stalling = threading.Event()
tunnels = set()
tunnels_lock = threading.Lock()


def log(*words):
    print(*words, flush=True)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def dns_answer(query):
    """A records for INTRANET_NAME; no such name for everything else."""
    if len(query) < 12:
        return None
    labels, at = [], 12
    while at < len(query) and query[at]:
        labels.append(query[at + 1:at + 1 + query[at]].decode("ascii", "replace"))
        at += 1 + query[at]
    question = query[12:at + 5]
    qtype = struct.unpack("!H", query[at + 1:at + 3])[0]
    known = ".".join(labels).lower() == INTRANET_NAME
    answer = b""
    if known and qtype == 1:
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 30, 4) + socket.inet_aton(TUNNEL_PEER)
    flags = 0x8180 if known else 0x8183
    return (query[:2] + struct.pack("!HHHHH", flags, 1, 1 if answer else 0, 0, 0) +
            question + answer)


def tunnel_reply(packet):
    """(what was answered, reply packet) for a packet to TUNNEL_PEER, else None."""
    if len(packet) < 28 or packet[0] >> 4 != 4:
        return None
    header = (packet[0] & 0xF) * 4
    if packet[16:20] != socket.inet_aton(TUNNEL_PEER):
        return None
    body = packet[header:]
    if packet[9] == 1 and body[0] == 8:  # ICMP echo request
        icmp = bytearray(body)
        icmp[0], icmp[2:4] = 0, b"\0\0"
        icmp[2:4] = struct.pack("!H", checksum(bytes(icmp)))
        what, payload = "ping", bytes(icmp)
    elif packet[9] == 17 and struct.unpack("!H", body[2:4])[0] == 53:  # DNS
        message = dns_answer(body[8:])
        if message is None:
            return None
        ports = body[2:4] + body[0:2]
        what, payload = "dns", ports + struct.pack("!HH", 8 + len(message), 0) + message
    else:
        return None
    head = bytearray(packet[:header])
    head[2:4] = struct.pack("!H", header + len(payload))
    head[10:12] = b"\0\0"
    head[12:16], head[16:20] = packet[16:20], packet[12:16]
    head[10:12] = struct.pack("!H", checksum(bytes(head)))
    return what, bytes(head) + payload


class Handler(socketserver.BaseRequestHandler):
    def read_exactly(self, count):
        data = b""
        while len(data) < count:
            chunk = self.request.recv(count - len(data))
            if not chunk:
                raise ConnectionError("closed")
            data += chunk
        return data

    def reply(self, status, body, content_type="text/xml"):
        body = body.encode()
        self.request.sendall(
            f"HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)

    def handle(self):
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.request.recv(1)
            if not chunk:
                return
            head += chunk
        lines = head.decode("latin-1").split("\r\n")
        method, target = lines[0].split(" ")[:2]
        headers = dict(line.split(": ", 1) for line in lines[1:] if ": " in line)
        url = urllib.parse.urlsplit(target)
        query = dict(urllib.parse.parse_qsl(url.query))
        length = int(headers.get("Content-Length", 0))
        form = dict(urllib.parse.parse_qsl(self.read_exactly(length).decode())) if length else {}
        log("REQ", method, url.path)
        cookie_ok = not revoked.is_set() and \
            (form.get("authcookie") or query.get("authcookie")) == AUTHCOOKIE

        if url.path.endswith("/prelogin.esp"):
            self.reply(200, "<prelogin-response><status>Success</status><region>US</region>"
                            "</prelogin-response>")
        elif url.path == "/ssl-vpn/login.esp":
            if (form.get("user"), form.get("passwd")) != (USER, PASSWORD):
                return self.reply(512, "Invalid username or password", "text/plain")
            args = ["", AUTHCOOKIE, "persistent", "Portal", USER, "auth", "vsys1", "corp", "", "",
                    "", "", "tunnel", "-1", "4100", "", "", "", ""]
            self.reply(200, "<jnlp><application-desc>" +
                       "".join(f"<argument>{a}</argument>" for a in args) +
                       "</application-desc></jnlp>")
        elif url.path == "/ssl-vpn/getconfig.esp":
            if not cookie_ok:
                return self.reply(200, "errors getting SSL/VPN config", "text/plain")
            # No <ipsec>: the client uses the SSL tunnel.
            self.reply(200, f"<response status=\"success\"><ip-address>{CLIENT_IP}</ip-address>"
                            "<netmask>255.255.255.255</netmask><mtu>1300</mtu>"
                            f"<dns><member>{TUNNEL_PEER}</member></dns>"
                            "<dns-suffix><member>corp.example</member></dns-suffix>"
                            "<access-routes><member>10.9.8.0/24</member></access-routes>"
                            "<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>"
                            "<lifetime>86400</lifetime><timeout>10800</timeout></response>")
        elif url.path == "/ssl-vpn/hipreportcheck.esp":
            if not cookie_ok:
                return self.reply(512, "Invalid authentication cookie", "text/plain")
            self.reply(200, "<response><hip-report-needed>no</hip-report-needed></response>")
        elif url.path == "/ssl-vpn/logout.esp":
            if not cookie_ok:
                return self.reply(512, "Invalid authentication cookie", "text/plain")
            self.reply(200, "<response status=\"success\"/>")
        elif url.path == "/ssl-tunnel-connect.sslvpn":
            if not cookie_ok:
                return self.reply(502, "bad cookie", "text/plain")
            self.tunnel()
        else:
            self.reply(404, "not found", "text/plain")

    def tunnel(self):
        """Frames: magic, ethertype, length, 1, 0, then one packet."""
        if stalling.is_set():
            log("TUNNEL stalled")
            while self.request.recv(4096):
                pass
            return
        with tunnels_lock:
            tunnels.add(self.request)
        log("TUNNEL open")
        self.request.sendall(b"START_TUNNEL")
        try:
            while True:
                magic, ethertype, length = struct.unpack("!IHH", self.read_exactly(8))
                self.read_exactly(8)
                packet = self.read_exactly(length)
                assert magic == MAGIC, "bad frame"
                if ethertype == 0:  # keepalive
                    reply = b""
                else:
                    answered = tunnel_reply(packet)
                    if answered is None:
                        continue
                    log("TUNNEL", answered[0], "answered")
                    reply = answered[1]
                self.request.sendall(struct.pack("!IHH", MAGIC, ethertype, len(reply)) +
                                     struct.pack("<II", 1, 0) + reply)
        except (OSError, ConnectionError):
            pass
        finally:
            with tunnels_lock:
                tunnels.discard(self.request)
            log("TUNNEL closed")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, context):
        self.context = context
        super().__init__(address, Handler)

    def get_request(self):
        sock, address = super().get_request()
        return self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request, client_address):
        log("ERROR", sys.exc_info()[1])


def drop_tunnels(*_):
    revoked.set()
    with tunnels_lock:
        for sock in list(tunnels):
            sock.shutdown(socket.SHUT_RDWR)
    log("SESSION revoked")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    signal.signal(signal.SIGUSR1, drop_tunnels)
    signal.signal(signal.SIGUSR2, lambda *_: stalling.set())
    with Server((args.listen, args.port), context) as server:
        log("LISTENING", args.listen, args.port)
        server.serve_forever(poll_interval=0.1)


if __name__ == "__main__":
    main()
