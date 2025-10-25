#!/usr/bin/env python3
from pwn import *
import ssl
import socket

context.log_level = 'warn'

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

print("Trying TLS/SSL connection...")
try:
    # Create SSL context
    context_ssl = ssl.create_default_context()
    context_ssl.check_hostname = False
    context_ssl.verify_mode = ssl.CERT_NONE
    
    # Create socket and wrap with SSL
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect((HOST, PORT))
    
    ssl_sock = context_ssl.wrap_socket(sock, server_hostname=HOST)
    
    print(f"[+] TLS connection established!")
    print(f"    Cipher: {ssl_sock.cipher()}")
    print(f"    Version: {ssl_sock.version()}")
    
    # Try sending HTTP over TLS
    ssl_sock.send(b"GET / HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n\r\n")
    response = ssl_sock.recv(4096)
    print(f"\nResponse:")
    print(response.decode('latin-1'))
    
    ssl_sock.close()
except ssl.SSLError as e:
    print(f"SSL Error: {e}")
    print("Not a TLS server, or TLS not configured properly")
except Exception as e:
    print(f"Error: {e}")

print("\n" + "="*60)
print("Maybe it's actually HTTP (not HTTPS) on port 443...")
print("All our previous tests were HTTP, which have been working.")
print("\nLet me try a different approach - sending non-HTTP data:")

try:
    io = remote(HOST, PORT, level='error')
    # Send some non-HTTP data
    io.send(b"\x00\x01\x02\x03\x04\x05")
    response = io.recvall(timeout=2)
    print(f"Response to binary data: {response}")
    io.close()
except Exception as e:
    print(f"Error: {e}")

print("\n" + "="*60)
print("Trying magic bytes / protocol detection:")

# Try various protocol headers
protocols = [
    (b"SSH-2.0-OpenSSH\r\n", "SSH"),
    (b"EHLO test\r\n", "SMTP"),
    (b"USER anonymous\r\n", "FTP"),
    (b"\x05\x01\x00", "SOCKS5"),
    (b"CONNECT test:80 HTTP/1.1\r\n\r\n", "HTTP CONNECT"),
    (b"tiny\n", "tiny command"),
    (b"pwn\n", "pwn command"),
    (b"flag\n", "flag command"),
    (b"help\n", "help command"),
    (b"ls\n", "ls command"),
    (b"cat flag\n", "cat flag"),
]

for proto_data, proto_name in protocols:
    try:
        io = remote(HOST, PORT, level='error')
        io.send(proto_data)
        response = io.recvall(timeout=1)
        if response and b"400 Bad Request" not in response and b"404" not in response:
            print(f"[+] {proto_name}: {response[:100]}")
        io.close()
    except:
        pass
