#!/usr/bin/env python3
from pwn import *
import ssl
import socket

context.log_level = 'info'

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

def tls_connect():
    context_ssl = ssl.create_default_context()
    context_ssl.check_hostname = False
    context_ssl.verify_mode = ssl.CERT_NONE
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect((HOST, PORT))
    
    ssl_sock = context_ssl.wrap_socket(sock, server_hostname=HOST)
    return ssl_sock

print("Connecting to exec service...")
ssl_sock = tls_connect()

# Read initial message
welcome = ssl_sock.recv(4096)
print(f"Received: {welcome}")

# Try sending commands
commands = [
    b"help\n",
    b"?\n",
    b"ls\n",
    b"flag\n",
    b"cat flag\n",
    b"id\n",
    b"whoami\n",
    b"pwd\n",
]

print("\nTrying various commands:")
for cmd in commands:
    try:
        print(f"\nSending: {cmd.strip()}")
        ssl_sock.send(cmd)
        response = ssl_sock.recv(4096)
        if response:
            print(f"Response: {response}")
    except Exception as e:
        print(f"Error: {e}")
        # Reconnect
        try:
            ssl_sock.close()
        except:
            pass
        ssl_sock = tls_connect()
        ssl_sock.recv(4096)  # Read welcome message

ssl_sock.close()
