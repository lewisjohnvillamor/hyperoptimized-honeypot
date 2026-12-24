#!/usr/bin/env python3
"""Hold the decoys against the real programs: send both the same bytes, show every difference.

    python3 tools/compare_real.py REAL_BASE DECOY_BASE [SERVICE...]

Each service listens on 127.0.0.1 at base + its offset (see PROBES). Start the
genuine servers yourself, on a disposable machine. What legitimately varies
(dates, salts, connection numbers, host names) is masked first. A pause of
more than half a second on one side only counts as a difference.
"""
import concurrent.futures
import re
import socket
import struct
import sys
import time

FIRST = b"SCRAM-SHA-256\0" + struct.pack(">I", 28) + b"n,,n=,r=abcdefghijklmnopqrst"
FINAL = b"c=biws,r=%NONCE%,p=" + b"A" * 43 + b"="


def pg(user):
    body = b"user\0" + user + b"\0database\0hr\0\0"
    return struct.pack(">II", len(body) + 8, 196608) + body


def mysql(user, proof, plugin):
    body = b"\x05\xa6\x0b\0\0\0\0\1\x21" + bytes(23) + user + b"\0" + proof + plugin + b"\0"
    return struct.pack("<I", 0x01000000 | len(body)) + body


def web(method, path, *headers, version="1.1", body=""):
    return "\r\n".join([f"{method} {path} HTTP/{version}", *headers, "", body]).encode()


# service: (port offset, conversations). None waits for a greeting.
PROBES = {
    "ftp": (21, [
        [None, b"USER bob\r\n", b"PASS x\r\n", b"USER al\r\n", b"PASS y\r\n", b"SYST\r\n", b"USER c\r\n", b"PASS z\r\n"],
        [None, b"SYST\r\n", b"FEAT\r\n", b"AUTH TLS\r\n", b"HELP\r\n", b"user x\r\n", b"QUIT\r\n"],
        [None, b"PASS x\r\n", b"GET / HTTP/1.1\r\n\r\n"]]),
    "telnet": (24, [[None, b"root\r\n", b"pw\r\n", b"bo\r\0", b"x\r\0"], [None, b"\r\n", b"x\r\n"], [None, b"a\r\n", b"\x7fb\x08c\r\n"]]),
    "web": (80, [
        [web("GET", "/", "Host: a"), web("GET", "/nope", "Host: a"), web("GET", "/x?y", "Host: a", "Connection: close")],
        [web("GET", "/x", version="1.0")], [web("GET", "/", version="1.0")], [web("HEAD", "/", "Host: a"), web("HEAD", "/n", "Host: a")],
        [web("POST", "/", "Host: a", "Content-Length: 1", body="x"), web("POST", "/n", "Host: a", "Content-Length: 0")],
        [web("GET", "/")], [b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc"], [b"BLAH\r\n\r\n"], [b"get / HTTP/1.1\r\nHost: a\r\n\r\n"], [web("OPTIONS", "/", "Host: a")],
        [web("PROPFIND", "/", "Host: a")], [web("TRACE", "/", "Host: a")], [web("FOO", "/q", "Host: a")], [b"GET /spl", b"it HTTP/1.1\r\nHo", b"st: a\r\n\r\n"], [b"SSH-2.0-x\r\n"], [b"GET / FTP/1\r\n\r\n"], [b"GET /a\tb\x1b HTTP/1.1\r\nHost: a\r\n\r\n"], [web("GET", "/%zz", "Host: a")], [web("GET", "//x/../y", "Host: a")], [web("GET", "http://b/", "Host: a")], [web("GET", "/", "Host: a", "X-Pad: " + "a" * 7000)]]),
    "redis": (379, [
        [b"PING\r\n", b"INFO\r\n", b"AUTH x\r\n", b"AUTH a b\r\n", b"FOO bar baz\r\n", b"*2\r\n$4\r\nAUTH\r\n$1\r\nx\r\n", b"HELLO 3\r\n", b"AUTH\r\n", b"GET\r\n", b"QUIT\r\n"],
        [web("GET", "/", "Host: x")], [web("POST", "/", "Host: x")], [b"*1\r\n$4\r\nPING\r\n", b"\r\n", b"*a\r\n"], [b"CONFIG GET dir\r\n", b"COMMAND\r\n", b"CLIENT LIST\r\n", b"SET a\r\n", b"KEYS *\r\n", b"SLAVEOF a 1\r\n", b"BLAH\r\n"]]),
    "postgres": (432, [
        [pg(b"eve"), b"p" + struct.pack(">I", 4 + len(FIRST)) + FIRST, FINAL], [b"\r\n\r\n"], [struct.pack(">II", 8, 131072)], [b"\0\0\0\xa4\xffSMBr" + bytes(156)], [b"GET / HTTP/1.1\r\n\r\n"], [struct.pack(">II", 9, 196608) + b"\0"]]),
    "mysql": (306, [
        [None, mysql(b"bob", b"\x14" + b"h" * 20, b"mysql_native_password"), b"\x14\0\0\3" + b"h" * 20], [None, mysql(b"bob", b"\0", b"mysql_native_password"), b"\0\0\0\3"],
        [None, mysql(b"bob", b"\x20" + b"h" * 32, b"caching_sha2_password"), b"\1\0\0\3\2"], [None, mysql(b"root", b"\x20" + b"h" * 32, b"caching_sha2_password")],
        [None, b"GET / HTTP/1.1\r\n\r\n"]]),
    "ssh": (22, [[None, b"SSH-2.0-Go\r\n"], [None, b"GET / HTTP/1.1\r\n\r\n"], [None, b"SSH-1.5-x\r\n"]]),
}
MASKS = [
    (rb"(Date|Last-Modified): [^\r]*", rb"\1: *"), (rb'ETag: "[0-9a-f]+-', b'ETag: "*-'), (rb"r=abcdefghijklmnopqrst[^,]*,s=[^,]*", b"r=*,s=*"),
    (rb"(?s)^(.\0\0\0\n8\.0[^\0]*\0).{4}.{8}(\0.{18}).{12}", rb"\1*\2*"), (rb"[a-z0-9-]+ login: ", b"* login: "), (rb"(?s)^.(\0\0\x02\xff.*'@')[^']*'", rb"\1*'"),
    (rb"(?s)(\xfemysql_native_password\0).{20}\0", rb"\1*"), (rb"sntrup761x25519-sha512@openssh.com,", b""), (rb"(?s)^....(.)\x14.{16}\0\0..", b"*"), (rb"\0\0\0.rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,", b"\0\0\0*"), (rb"\0\0\0\x0bssh-ed25519", b"\0\0\0*ssh-ed25519"),
]


def talk(port, conversation):
    result, nonce = [], b""
    with socket.create_connection(("127.0.0.1", port), 3) as s:
        for message in conversation:
            started, reply, delay, end = time.time(), b"", 0, ""
            try:
                if message == FINAL:
                    body = message.replace(b"%NONCE%", nonce)
                    message = b"p" + struct.pack(">I", 4 + len(body)) + body
                if message:
                    s.sendall(message)
                s.settimeout(4.5)
                while True:
                    try:
                        data = s.recv(9999)
                    except TimeoutError:
                        break
                    if not data:
                        end = " CLOSED"
                        break
                    if not reply:
                        delay = time.time() - started
                    reply += data
                    # A pause may follow the first bytes; wait long enough to see it.
                    s.settimeout(3.6 if re.fullmatch(rb"[\r\n]*", reply) else .3)
                    if b"incorrect" in data:
                        delay = time.time() - started
            except OSError:
                end = " CLOSED"
            found = re.search(rb"r=([^,]+),s=", reply)
            nonce = found.group(1) if found else nonce
            for pattern, new in MASKS:
                reply = re.sub(pattern, new, reply)
            result.append((message, reply, "slow" if delay > .5 else "prompt", end))
            if end:
                break
    return result


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    real, decoy, names = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:] or list(PROBES)
    different = total = 0
    with concurrent.futures.ThreadPoolExecutor(80) as pool:
        jobs = [(n, i, pool.submit(talk, real + PROBES[n][0], c), pool.submit(talk, decoy + PROBES[n][0], c)) for n in names for i, c in enumerate(PROBES[n][1])]
    for name, i, a, b in jobs:
        for x, y in zip(a.result() + [None] * 20, b.result() + [None] * 20):
            if x is None and y is None:
                break
            total += 1
            if x is None or y is None or x[1:] != y[1:]:
                different += 1
                print(f"{name} #{i} after {(x or y)[0]!r:.60}\n  real  {x and x[1:]!r:.700}\n  decoy {y and y[1:]!r:.700}")
    print(f"{total - different} of {total} answers identical")
    sys.exit(different > 0)


if __name__ == "__main__":
    main()
