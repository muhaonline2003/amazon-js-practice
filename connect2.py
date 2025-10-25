#!/usr/bin/env python3
from pwn import *

context.log_level = 'debug'

HOST = '58fbf0ab4786d7a6.chal.ctf.ae'
PORT = 443

try:
    # Try connecting
    io = remote(HOST, PORT)
    
    # Receive any initial output
    print(io.recvuntil(b'\n', timeout=2))
    
    io.interactive()
except Exception as e:
    print(f"Error: {e}")
