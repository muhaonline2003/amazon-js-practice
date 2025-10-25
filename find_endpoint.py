#!/usr/bin/env python3
from pwn import *

context.log_level = 'error'

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

def test_path(path):
    try:
        io = remote(HOST, PORT, level='error')
        req = f"GET /{path} HTTP/1.1\r\nHost: test\r\n\r\n".encode()
        io.send(req)
        response = io.recvline(timeout=2)
        io.close()
        return response.decode('latin-1')
    except:
        return ""

# Common paths
paths = [
    "", "index", "index.html", "flag", "flag.txt",
    "admin", "api", "test", "tiny", "pwn",
    "exploit", "shell", "exec", "cmd"
]

print("Testing common paths:")
for path in paths:
    response = test_path(path)
    if response and "200" in response:
        print(f"[+] Found: /{path}")
        print(f"    {response}")
    elif response and "404" not in response:
        print(f"[*] Different response for /{path}: {response}")

# Try POST
print("\n" + "="*50)
print("Testing POST /:")
try:
    io = remote(HOST, PORT, level='error')
    req = b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\ntest"
    io.send(req)
    response = io.recvall(timeout=2)
    print(response.decode('latin-1'))
    io.close()
except Exception as e:
    print(f"Error: {e}")

# Try other HTTP methods
print("\n" + "="*50)
for method in ["PUT", "DELETE", "OPTIONS", "HEAD", "TRACE"]:
    try:
        io = remote(HOST, PORT, level='error')
        req = f"{method} / HTTP/1.1\r\nHost: test\r\n\r\n".encode()
        io.send(req)
        response = io.recvline(timeout=1).decode('latin-1')
        if "404" not in response:
            print(f"{method}: {response.strip()}")
        io.close()
    except:
        pass
