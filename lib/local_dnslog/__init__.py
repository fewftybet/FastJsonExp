#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地 HTTP 回调服务模块
用于内网环境下接收目标服务器的 HTTP 回连请求
"""

import threading
import time
from http.server import HTTPServer, SimpleHTTPRequestHandler
import os
import socket


class LocalHTTPHandler(SimpleHTTPRequestHandler):
    """本地 HTTP 请求处理类，记录所有访问请求"""

    def __init__(self, request, client_address, server):
        self.requests_log = server.requests_log
        super().__init__(request, client_address, server)

    def do_GET(self):
        self.log_request()
        self._send_response()

    def do_POST(self):
        self.log_request()
        self._send_response()

    def do_HEAD(self):
        self.log_request()
        self._send_response()

    def _send_response(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(b'OK')

    def log_request(self, code='-', size='-'):
        request_info = {
            'protocol': 'http',
            'remote-address': self.client_address[0],
            'path': self.path,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'method': self.command,
            'headers': dict(self.headers)
        }
        self.requests_log.append(request_info)
        print(f"[*] [{request_info['timestamp']}] {request_info['remote-address']} -> {self.command} {self.path}")

    def log_message(self, format, *args):
        pass


class LocalHTTPServer:
    """本地 HTTP 回调服务器管理类"""

    def __init__(self, port=8080):
        self.port = port
        self.server = None
        self.server_thread = None
        self.local_ip = self._get_local_ip()
        self.requests_log = []
        self._consumed_count = 0
        self.domain = f"http://{self.local_ip}:{port}"

    def _get_local_ip(self):
        """获取本机 IP 地址"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(('8.8.8.8', 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return '127.0.0.1'

    def start(self):
        """启动 HTTP 服务器"""
        self.requests_log = []
        self._consumed_count = 0

        self.server = HTTPServer(('0.0.0.0', self.port), LocalHTTPHandler)
        self.server.requests_log = self.requests_log
        self.server_thread = threading.Thread(target=self.server.serve_forever)
        self.server_thread.daemon = True
        self.server_thread.start()

        print(f"\n[+] 本地 HTTP 服务器已启动: http://0.0.0.0:{self.port}")
        print(f"[+] 本机 IP: {self.local_ip}")
        print(f"[+] 请在 payload 中使用: {self.domain}")
        print("[+] 等待目标访问...\n")

        return self.domain

    def stop(self):
        """停止服务器"""
        if self.server:
            self.server.shutdown()
            print("\n[+] 本地 HTTP 服务器已关闭")

    def get_requests(self):
        """获取所有请求记录"""
        return self.requests_log

    def poll(self):
        """
        兼容 Interactsh 的 poll 方法，仅返回自上次 poll 以来的新增请求
        """
        new_requests = self.requests_log[self._consumed_count:]
        self._consumed_count = len(self.requests_log)
        return new_requests
