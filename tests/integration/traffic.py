"""实验命名空间内的一次 TCP 会话。父进程用标准输入精确控制何时发送数据。"""
import socket
import sys
import time

role, local, remote, port, size = sys.argv[1:]
port, size = int(port), int(size)
family = socket.AF_INET6 if ":" in local else socket.AF_INET
with socket.socket(family, socket.SOCK_STREAM) as sock:
    sock.settimeout(25)
    if role == "server":
        sock.bind((local, port))
        sock.listen(1)
        print("listening", flush=True)
        conn, _ = sock.accept()
        with conn:
            conn.settimeout(25)
            received = 0
            while received < size:
                chunk = conn.recv(65536)
                if not chunk:
                    raise RuntimeError(f"short payload: {received}/{size}")
                received += len(chunk)
            conn.sendall(b"K")
    else:
        sock.bind((local, port + 1000))
        sock.connect((remote, port))
        print("connected", flush=True)
        if sys.stdin.readline().strip() != "send":
            raise RuntimeError("missing transfer command")
        payload = b"x" * 65536
        start = time.perf_counter()
        remaining = size
        while remaining:
            n = min(len(payload), remaining)
            sock.sendall(payload[:n])
            remaining -= n
        if sock.recv(1) != b"K":
            raise RuntimeError("missing server acknowledgement")
        print(time.perf_counter() - start, flush=True)
