#!/usr/bin/env python3
"""A fake GlobalProtect gateway for integration tests.

Serves the HTTPS API and the SSL tunnel. Inside the tunnel, TUNNEL_PEER answers
pings and is the VPN's DNS server, which knows INTRANET_NAME. Standard library
only; see tests/integration/README.md.

SIGUSR1 drops every tunnel and rejects the cookie from then on, as a gateway
ending the session would. After SIGUSR2, tunnel requests are never answered.

It is also a portal listing two gateways, both itself. With --challenge, a
password login asks for a second factor (MFA_CODE).

With --saml, sign-in goes through an identity provider on its own port (and
certificate): a password page, then a second factor, then back to the gateway's
ACS, which reports the result the way --saml-result says.
"""
import argparse
import base64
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
PRELOGIN_COOKIE, SAML_USER, MFA_CODE = "prelogin-7c1e9a", "carol", "246810"
saml = argparse.Namespace(mode="off", result="headers", idp="", acs="")
challenge = argparse.Namespace(on=False, address="")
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

    def reply(self, status, body, content_type="text/xml", headers=""):
        body = body.encode()
        self.request.sendall(
            f"HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\n{headers}"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)

    def page(self, body, headers=""):
        self.reply(200, f"<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head>"
                        f"<body style=\"font-family:sans-serif;margin:4em\">{body}</body></html>",
                   "text/html; charset=utf-8", headers)

    def read_request(self):
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.request.recv(1)
            if not chunk:
                return None
            head += chunk
        lines = head.decode("latin-1").split("\r\n")
        method, target = lines[0].split(" ")[:2]
        headers = dict(line.split(": ", 1) for line in lines[1:] if ": " in line)
        url = urllib.parse.urlsplit(target)
        query = dict(urllib.parse.parse_qsl(url.query))
        length = int(headers.get("Content-Length", 0))
        form = dict(urllib.parse.parse_qsl(self.read_exactly(length).decode())) if length else {}
        return method, url, query, form

    def handle(self):
        request = self.read_request()
        if request is None:
            return
        method, url, query, form = request
        log("REQ", method, url.path)
        cookie_ok = not revoked.is_set() and \
            (form.get("authcookie") or query.get("authcookie")) == AUTHCOOKIE

        if url.path == "/global-protect/getconfig.esp":
            if (form.get("user"), form.get("passwd")) != (USER, PASSWORD):
                return self.reply(512, "Invalid username or password", "text/plain")
            entries = "".join(
                f"<entry name=\"{challenge.address}\"><description>{name}</description>"
                f"<priority-rule><entry name=\"Any\"><priority>{priority}</priority></entry>"
                "</priority-rule></entry>" for name, priority in (("East", 2), ("West", 1)))
            return self.reply(200, "<policy><gateways><external><list>" + entries +
                              "</list></external></gateways></policy>")
        if url.path.endswith("/prelogin.esp"):
            self.reply(200, "<prelogin-response><status>Success</status><region>US</region>" +
                       saml_prelogin() + "</prelogin-response>")
        elif url.path == "/SAML20/SP/ACS" and saml.mode != "off" and method == "POST":
            self.saml_result(form.get("SAMLResponse", ""))
        elif url.path == "/ssl-vpn/login.esp":
            if saml.mode == "off":
                user = form.get("user")
                answered = challenge.on and form.get("inputStr") == "step2"
                if (user, form.get("passwd")) != (USER, MFA_CODE if answered else PASSWORD):
                    return self.reply(512, "Invalid username or password", "text/plain")
                if challenge.on and not answered:
                    return self.reply(200, "<challenge><respmsg>Enter the code from your phone"
                                           "</respmsg><inputstr>step2</inputstr></challenge>")
            else:
                user = form.get("user")
                if (user, form.get("prelogin-cookie")) != (SAML_USER, PRELOGIN_COOKIE):
                    return self.reply(512, "Invalid username or password", "text/plain")
            args = ["", AUTHCOOKIE, "persistent", "Portal", user, "auth", "vsys1", "corp", "", "",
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

    def saml_result(self, user):
        result = (f"<saml-auth-status>1</saml-auth-status><saml-username>{user}</saml-username>"
                  f"<prelogin-cookie>{PRELOGIN_COOKIE}</prelogin-cookie>")
        if saml.result == "headers":
            self.page("<p>Login Successful!</p>",
                      f"saml-auth-status: 1\r\nsaml-username: {user}\r\n"
                      f"prelogin-cookie: {PRELOGIN_COOKIE}\r\n")
        elif saml.result == "comment":
            self.page(f"<p>Login Successful!</p><!-- {result} -->")
        else:  # the default-browser ending
            link = "globalprotectcallback:" + base64.b64encode(
                f"<html><!-- {result} --></html>".encode()).decode()
            self.page(f"<p><a href=\"{link}\">Continue</a></p>"
                      f"<script>location.href=\"{link}\"</script>")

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


def saml_prelogin():
    if saml.mode == "off":
        return ""
    if saml.mode == "redirect":
        request = f"{saml.idp}/sso?SAMLRequest=abc"
        method = "REDIRECT"
    else:
        request = (f"<html><body onload=\"document.forms[0].submit()\"><form method=\"POST\" "
                   f"action=\"{saml.idp}/sso\"><input type=\"hidden\" name=\"SAMLRequest\" "
                   f"value=\"abc\"></form></body></html>")
        method = "POST"
    return (f"<saml-auth-method>{method}</saml-auth-method><saml-request>"
            f"{base64.b64encode(request.encode()).decode()}</saml-request>")


class Provider(Handler):
    """The identity provider: password, then a second factor."""

    def handle(self):
        request = self.read_request()
        if request is None:
            return
        method, url, _, form = request
        log("IDP", method, url.path)
        # Result headers from anywhere but the gateway must be ignored.
        spoof = ("saml-auth-status: 1\r\nsaml-username: mallory\r\n"
                 "prelogin-cookie: spoofed\r\n")
        field = "font-size:1.5em;margin:0.3em 0;display:block"
        if url.path == "/sso":
            self.page(f"<h1>Example Identity Provider</h1><form method=\"post\" action=\"/login\">"
                      f"<input name=\"username\" placeholder=\"User\" autofocus style=\"{field}\">"
                      f"<input name=\"password\" type=\"password\" placeholder=\"Password\" "
                      f"style=\"{field}\"><button style=\"{field}\">Sign in</button></form>",
                      spoof)
        elif url.path == "/login" and method == "POST":
            if (form.get("username"), form.get("password")) != (SAML_USER, PASSWORD):
                return self.page("<h1>Wrong password</h1>")
            self.page(f"<h1>Verify it's you</h1><form method=\"post\" action=\"/mfa\">"
                      f"<input type=\"hidden\" name=\"user\" value=\"{SAML_USER}\">"
                      f"<input name=\"code\" placeholder=\"Code\" autofocus style=\"{field}\">"
                      f"<button style=\"{field}\">Verify</button></form>")
        elif url.path == "/mfa" and method == "POST":
            if form.get("code") != MFA_CODE:
                return self.page("<h1>Wrong code</h1>")
            self.page(f"<form method=\"post\" action=\"{saml.acs}\"><input type=\"hidden\" "
                      f"name=\"SAMLResponse\" value=\"{form.get('user')}\"></form>"
                      f"<script>document.forms[0].submit()</script>")
        else:
            self.reply(404, "not found", "text/plain")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, context, handler=Handler):
        self.context = context
        super().__init__(address, handler)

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
    parser.add_argument("--saml", choices=["off", "redirect", "post"], default="off")
    parser.add_argument("--saml-result", choices=["headers", "comment", "link"], default="headers")
    parser.add_argument("--idp-port", type=int, default=8444)
    parser.add_argument("--idp-cert")
    parser.add_argument("--idp-key")
    parser.add_argument("--challenge", action="store_true")
    args = parser.parse_args()
    challenge.on, challenge.address = args.challenge, f"{args.listen}:{args.port}"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    signal.signal(signal.SIGUSR1, drop_tunnels)
    signal.signal(signal.SIGUSR2, lambda *_: stalling.set())
    saml.mode, saml.result = args.saml, args.saml_result
    saml.idp = f"https://{args.listen}:{args.idp_port}"
    saml.acs = f"https://{args.listen}:{args.port}/SAML20/SP/ACS"
    if args.saml != "off":
        idp_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        idp_context.load_cert_chain(args.idp_cert or args.cert, args.idp_key or args.key)
        provider = Server((args.listen, args.idp_port), idp_context, Provider)
        threading.Thread(target=provider.serve_forever, daemon=True).start()
    with Server((args.listen, args.port), context) as server:
        log("LISTENING", args.listen, args.port)
        server.serve_forever(poll_interval=0.1)


if __name__ == "__main__":
    main()
