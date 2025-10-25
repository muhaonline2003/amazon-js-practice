#!/usr/bin/env python3
import socket

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect((HOST, PORT))
    
    # Receive initial data
    data = s.recv(4096)
    print("Received:")
    print(data.decode('latin-1'))
    
    # Try sending some input
    s.send(b"test\n")
    data = s.recv(4096)
    print("After sending 'test':")
    print(data.decode('latin-1'))
    
    s.close()
except Exception as e:
    print(f"Error: {e}")
