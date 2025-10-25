#!/usr/bin/env python3
from pwn import *

context.log_level = 'warn'

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

def test_payload(payload):
    try:
        io = remote(HOST, PORT, level='error')
        io.send(payload)
        response = io.recvall(timeout=2)
        io.close()
        return response
    except Exception as e:
        return b""

# Try different inputs
print("Testing basic input:")
response = test_payload(b"A\n")
print(f"Response: {response}")

print("\nTesting longer input:")
response = test_payload(b"A" * 100 + b"\n")
print(f"Response: {response}")

print("\nTesting very long input (potential buffer overflow):")
response = test_payload(b"A" * 1000)
print(f"Response: {response}")

print("\nTesting pattern:")
response = test_payload(cyclic(200))
print(f"Response: {response}")
