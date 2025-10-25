#!/usr/bin/env python3
from pwn import *
import string

context.log_level = 'error'

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

def check_path(path):
    try:
        io = remote(HOST, PORT, level='error')
        req = f"GET {path} HTTP/1.1\r\nHost: test\r\n\r\n".encode()
        io.send(req)
        response = io.recvall(timeout=1)
        io.close()
        
        # Check for non-404 responses
        if b"404" not in response and response:
            return True, response
        return False, None
    except:
        return False, None

print("Bruteforcing paths...")
print("Testing single character paths:")

# Try all single characters
for c in string.ascii_lowercase + string.digits:
    found, resp = check_path(f"/{c}")
    if found:
        print(f"[+] Found: /{c}")
        print(f"    Response: {resp[:200]}")

# Common short paths
short_paths = [
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
    "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
    "_", "-", "~", "."
]

print("\nTesting two-character combinations:")
# Try some two-character combinations
for c1 in ['t', 'p', 'f', 'a', 's']:  # Starting with common letters
    for c2 in string.ascii_lowercase[:10]:
        found, resp = check_path(f"/{c1}{c2}")
        if found:
            print(f"[+] Found: /{c1}{c2}")
            print(f"    Response: {resp[:200]}")

# Try some specific interesting paths
interesting_paths = [
    "/", "/index", "/home", "/main", "/app", "/api",
    "/v1", "/v2", "/admin", "/user", "/login", "/auth",
    "/health", "/status", "/ping", "/echo", "/test",
    "/debug", "/info", "/version", "/robots.txt",
    "/favicon.ico", "/sitemap.xml", "/.well-known",
    "/tiny", "/pwn", "/exploit", "/flag", "/ctf",
    "/challenge", "/shell", "/cmd", "/exec", "/run",
    "/upload", "/download", "/file", "/read", "/write",
    "/p", "/t", "/f", "/s", "/h", "/e"
]

print("\nTesting interesting paths:")
for path in interesting_paths:
    found, resp = check_path(path)
    if found:
        print(f"[+] Found: {path}")
        print(f"    Response: {resp[:200]}")

# Try without leading slash
print("\nTrying without leading slash:")
found, resp = check_path("tiny")
if found:
    print(f"[+] Found: tiny (no slash)")
    print(f"    Response: {resp[:200]}")
