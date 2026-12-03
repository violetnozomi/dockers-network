"""节点上报和只读调用使用的、有超时的同源 HTTP 客户端。"""

import http.client
import ipaddress
import json
import ssl
from urllib.parse import urlsplit


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Client:
    def __init__(self, url, token="", ca=None, timeout=3):
        target = urlsplit(url)
        if (
            not target.hostname
            or target.username
            or target.password
            or target.query
            or target.fragment
        ):
            raise ValueError("invalid endpoint")
        if target.scheme == "https":
            context = ssl.create_default_context(cafile=ca)
            self.conn = http.client.HTTPSConnection(
                target.hostname, target.port, timeout=timeout, context=context
            )
        elif target.scheme == "http" and self._loopback(target.hostname):
            self.conn = http.client.HTTPConnection(
                target.hostname, target.port, timeout=timeout
            )
        else:
            raise ValueError("HTTPS required outside loopback")
        self.prefix = target.path.rstrip("/")
        self.token = token

    @staticmethod
    def _loopback(host):
        if host == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def request(self, method, path, data=None, *, timeout=None):
        if timeout is not None:
            self.conn.timeout = timeout
            if self.conn.sock is not None:
                self.conn.sock.settimeout(timeout)
        headers = {"Accept": "application/json"}
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(
                data, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            ).encode()
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        try:
            self.conn.request(method, self.prefix + path, body=body, headers=headers)
            res = self.conn.getresponse()
            raw = res.read(1_048_577)
            if len(raw) > 1_048_576:
                raise ValueError("response exceeds 1 MiB")
            if not 200 <= res.status < 300:
                raise RequestError(res.status, "HTTP " + str(res.status))
            return json.loads(raw) if raw else {}
        except Exception:
            self.conn.close()
            raise

    def close(self):
        self.conn.close()
