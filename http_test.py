#!/usr/bin/env python3
from pwn import *

context.log_level = 'warn'

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

def test_request(request):
    try:
        io = remote(HOST, PORT, level='error')
        io.send(request)
        response = io.recvall(timeout=2)
        io.close()
        return response
    except Exception as e:
        return f"Error: {e}".encode()

# Try valid HTTP requests
print("Testing GET /:")
req = b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"
print(test_request(req).decode('latin-1'))

print("\n" + "="*50)
print("Testing GET with long path:")
req = b"GET /" + b"A"*500 + b" HTTP/1.1\r\nHost: test\r\n\r\n"
response = test_request(req)
print(f"Response length: {len(response)}")
if response:
    print(response[:200].decode('latin-1', errors='ignore'))

print("\n" + "="*50)
print("Testing GET with very long path:")
req = b"GET /" + b"A"*5000 + b" HTTP/1.1\r\nHost: test\r\n\r\n"
response = test_request(req)
print(f"Response length: {len(response)}")
if response:
    print(response[:200].decode('latin-1', errors='ignore'))

print("\n" + "="*50)
print("Testing long Host header:")
req = b"GET / HTTP/1.1\r\nHost: " + b"A"*1000 + b"\r\n\r\n"
response = test_request(req)
print(f"Response length: {len(response)}")
if response:
    print(response[:200].decode('latin-1', errors='ignore'))
