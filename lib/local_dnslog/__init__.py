#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地DNSLog/HTTP服务模块
用于内网环境下Fastjson漏洞检测
"""

import threading
import time
from http.server import HTTPServer, SimpleHTTPRequestHandler
import os

class LocalDNSLogHandler(SimpleHTTPRequestHandler):
    """本地HTTP请求处理类，记录所有访问请求"""

    requests_log = []  # 存储所有请求日志

    def do_GET(self):
        """处理GET请求"""
        self.log_request()
        self._send_response()

    def do_POST(self):
        """处理POST请求"""
        self.log_request()
        self._send_response()

    def do_HEAD(self):
        """处理HEAD请求"""
        self.log_request()
        self._send_response()

    def _send_response(self):
        """发送响应"""
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(b'OK')

    def log_request(self, code='-', size='-'):
        """重写日志记录方法"""
        request_info = {
            'protocol': 'http',
            'remote-address': self.client_address[0],
            'path': self.path,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'method': self.command,
            'headers': dict(self.headers)
        }
        LocalDNSLogHandler.requests_log.append(request_info)

        # 终端输出
        print(f"[*] [{request_info['timestamp']}] {request_info['remote-address']} -> {self.command} {self.path}")

    def log_message(self, format, *args):
        """禁止默认日志输出"""
        pass


class LocalDNSServer:
    """本地HTTP服务器管理类"""

    def __init__(self, port=8080):
        self.port = port
        self.server = None
        self.server_thread = None
        self.local_ip = self._get_local_ip()
        self.domain = f"{self.local_ip}:{port}"

    def _get_local_ip(self):
        """获取本机IP地址"""
        import socket
        try:
            # 通过UDP连接获取本机IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(('8.8.8.8', 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return '127.0.0.1'

    def start(self):
        """启动HTTP服务器"""
        LocalDNSLogHandler.requests_log = []  # 清空历史请求

        self.server = HTTPServer(('0.0.0.0', self.port), LocalDNSLogHandler)
        self.server_thread = threading.Thread(target=self.server.serve_forever)
        self.server_thread.daemon = True
        self.server_thread.start()

        print(f"\n[+] 本地HTTP服务器已启动: http://0.0.0.0:{self.port}")
        print(f"[+] 本机IP: {self.local_ip}")
        print(f"[+] 请在payload中使用: {self.local_ip}:{self.port}")
        print(f"[+] 等待目标访问...\n")

        return self.domain

    def stop(self):
        """停止服务器"""
        if self.server:
            self.server.shutdown()
            print("\n[+] 本地HTTP服务器已关闭")

    def get_requests(self):
        """获取所有请求记录"""
        return LocalDNSLogHandler.requests_log

    def poll(self):
        """兼容Interactsh的poll方法"""
        return self.get_requests()
