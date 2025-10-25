#!/usr/bin/env python3
from pwn import *
import ssl
import socket
import time

context.log_level = 'warn'

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

def test_interaction(steps, desc):
    print(f"\n{'='*60}")
    print(f"Test: {desc}")
    print(f"{'='*60}")
    
    context_ssl = ssl.create_default_context()
    context_ssl.check_hostname = False
    context_ssl.verify_mode = ssl.CERT_NONE
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect((HOST, PORT))
    
    ssl_sock = context_ssl.wrap_socket(sock, server_hostname=HOST)
    
    # Initial message
    print(f"[1] Initial: {ssl_sock.recv(4096)}")
    
    # Execute steps
    for i, (action, data) in enumerate(steps, 2):
        if action == "send":
            print(f"[{i}] Sending: {repr(data)}")
            ssl_sock.send(data)
        elif action == "wait":
            print(f"[{i}] Waiting {data}s...")
            time.sleep(data)
        elif action == "recv":
            try:
                response = ssl_sock.recv(4096)
                print(f"[{i}] Received: {response}")
                if b"flag" in response.lower() or b"{" in response:
                    print(f"    [!!!] FOUND SOMETHING INTERESTING!")
            except socket.timeout:
                print(f"[{i}] Timeout (no data)")
        elif action == "recvall":
            all_data = b""
            try:
                sock.setblocking(False)
                while True:
                    try:
                        d = ssl_sock.recv(4096)
                        if not d:
                            break
                        all_data += d
                    except:
                        break
            except:
                pass
            if all_data:
                print(f"[{i}] Received all: {all_data}")
    
    # Final read attempt
    print(f"[Final] Trying to read any remaining data...")
    try:
        sock.setblocking(False)
        final = b""
        while True:
            try:
                d = ssl_sock.recv(4096)
                if not d:
                    break
                final += d
            except:
                break
        if final:
            print(f"[Final] Got: {final}")
    except:
        pass
    
    ssl_sock.close()

# Test 1: Send newline, wait, read
test_interaction([
    ("send", b"\n"),
    ("recv", None),
    ("wait", 2),
    ("recv", None),
], "Send newline, wait, see what happens")

# Test 2: Send command without newline, then newline
test_interaction([
    ("send", b"cat flag"),
    ("recv", None),
    ("send", b"\n"),
    ("recv", None),
    ("wait", 2),
    ("recv", None),
], "Send 'cat flag' then newline separately")

# Test 3: Send empty newline twice
test_interaction([
    ("send", b"\n"),
    ("recv", None),
    ("send", b"\n"),
    ("recv", None),
    ("wait", 2),
    ("recv", None),
], "Send two newlines")

# Test 4: Send command, wait without newline
test_interaction([
    ("send", b"cat flag"),
    ("wait", 3),
    ("recvall", None),
], "Send 'cat flag', wait without newline")

# Test 5: Interactive - send command then try to interact
print("\n" + "="*60)
print("Test: Full interactive with cat flag")
print("="*60)

context_ssl = ssl.create_default_context()
context_ssl.check_hostname = False
context_ssl.verify_mode = ssl.CERT_NONE

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(10)
sock.connect((HOST, PORT))

ssl_sock = context_ssl.wrap_socket(sock, server_hostname=HOST)

print(f"[1] Welcome: {ssl_sock.recv(4096)}")

print(f"[2] Sending: cat flag\\n")
ssl_sock.send(b"cat flag\n")

print(f"[3] Reading responses...")
for i in range(5):
    try:
        data = ssl_sock.recv(4096)
        if data:
            print(f"    [{i}] {data}")
        else:
            print(f"    [{i}] Connection closed")
            break
    except socket.timeout:
        print(f"    [{i}] Timeout")
        break
    time.sleep(0.5)

ssl_sock.close()
