# 作者：Diger_Young
# 版本：2026.06.18

import json
import sys
import os
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import lib.get as Get


def format_path(path):
    """
    处理路径信息
    :param path:
    :return: str
    """
    if "//" in path:
        path = path.replace("//", "/")
        path = path.replace(" ", "")
    return path


def format_req(dic):
    """
    将请求包信息格式化输出
    :param dic: 基础数据 dict
    :return: str
    """
    result = dic['type'].upper()

    if dic['type'].lower() == "get":
        # 从实际发送的 url 中提取 path+query
        parsed = urlparse(dic['url'])
        path_and_query = parsed.path
        if parsed.query:
            path_and_query += "?" + parsed.query
        result += f" {path_and_query} HTTP/1.1\r\n"
    elif dic['type'].lower() == "post":
        path = dic['path'].replace("$payload$", dic['payload'])
        result += f" {path} HTTP/1.1\r\n"

    # Host 值
    port = Get.get_port(dic['url'])
    if port:
        result += f"Host: {Get.get_host(dic['url'])}:{port}\r\n"
    else:
        result += f"Host: {Get.get_host(dic['url'])}\r\n"

    # 请求头信息
    for key, value in dic['header'].items():
        result += f"{key}: {value}\r\n"

    # 请求 payload
    if dic['type'].lower() == "post":
        result += "\r\n"
        result += dic['payload']

    return result


def format_res(response):
    """
    将返回包结果格式化输出
    :param response:
    :return: str
    """
    result = f"HTTP/1.1 {response.status_code}\r\n"
    for key, value in response.headers.items():
        result += f"{key}: {value}\r\n"
    result += "\r\n"
    try:
        result += str(json.loads(response.text))
    except Exception:
        text = response.text.replace('\\', '\\\\').replace('"', '\\"')
        result += text

    if '<div class=\\"title\\"><h1>Burp Suite Professional</h1></div>' in result:
        result = "Burp Suite 抓包报错，无法访问目标站点"
    return result


def _get_callback_config(dic, now_random):
    """
    根据当前检测模式返回回调地址配置
    :return: (ip_value, dnslog_value, type_value)
    """
    if dic.get('local'):
        domain = dic.get('ldap', '')
        host = domain.replace('http://', '').replace('https://', '')
        # 本地模式 $ip$ 直接返回 ip:port；$dnslog$ 返回 ip:port/{now} 以区分 payload
        ip_value = host
        dnslog_value = f"{host}/{now_random}" if now_random else host
        type_value = 'http'
    elif 'rmi' in dic:
        host = dic['rmi']
        ip_value = f"{now_random}.{host}" if now_random else host
        dnslog_value = ip_value
        type_value = 'rmi'
    elif 'ldap' in dic:
        host = dic['ldap']
        ip_value = f"{now_random}.{host}" if now_random else host
        dnslog_value = ip_value
        type_value = 'ldap'
    elif 'custom_dnslog' in dic:
        host = dic['custom_dnslog']
        ip_value = f"{now_random}.{host}" if now_random else host
        dnslog_value = ip_value
        type_value = 'ldap'
    else:
        host = 'dnslog.example.com'
        ip_value = f"{now_random}.{host}" if now_random else host
        dnslog_value = ip_value
        type_value = 'ldap'

    return ip_value, dnslog_value, type_value


def _replace_payload_vars(text, dic, now_random):
    """
    统一替换 payload 中的 $type$、$ip$、$dnslog$、$payload$ 占位符
    """
    ip_value, dnslog_value, type_value = _get_callback_config(dic, now_random)

    text = text.replace("$payload$", dic.get('payload', ''))
    text = text.replace("$ip$", ip_value)
    text = text.replace("$dnslog$", dnslog_value)
    text = text.replace("$type$", type_value)
    return text


def format_payload(dic, now_random):
    """
    1. 替换 payload 中的 $type$、$ip$ 等信息
    2. 将 payload 写入请求内容中
    支持 -p 参数指定注入位置：
      -p auth   → 注入到 URL 的 auth 参数
      -p Cookie → 注入到 Cookie 请求头
      -p Header:XXX → 注入到任意请求头
    :param dic:
    :param now: 当前的编号
    :return: body, header, body, url, display_payload
    """
    header = dic['header'].copy()  # 避免污染原字典
    body = ""
    url = dic['url'].replace(" ", "")
    raw_payload = dic['payload'].strip()

    # 生成用于显示的实际 payload
    display_payload = _replace_payload_vars(raw_payload, dic, now_random)

    # 获取注入模式
    param_name = dic.get('param_name', '')
    inject_type = 'body'
    header_key = ''

    if param_name:
        param_lower = param_name.lower()
        if param_lower == 'cookie':
            inject_type = 'cookie'
            header_key = 'Cookie'
        elif param_lower.startswith('header:'):
            inject_type = 'header'
            header_key = param_name.split(":", 1)[1].strip()
        else:
            inject_type = 'url_param'
            header_key = param_name

    if inject_type == 'url_param':
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        if header_key in params:
            params[header_key] = [raw_payload]
            new_query = urlencode(params, doseq=True)
            url = urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, new_query, parsed.fragment
            ))
            url = _replace_payload_vars(url, dic, now_random)
            body = ""
        else:
            print(f"[!] 警告：URL 中未找到参数 '{header_key}'，将使用默认 Body 模式")
            inject_type = 'body'

    if inject_type == 'cookie':
        cookie_val = _replace_payload_vars(raw_payload, dic, now_random)
        header['Cookie'] = cookie_val
        body = ""
        url = _replace_payload_vars(url, dic, now_random)
        # 清理 URL 中可能残留的占位符
        url = url.replace("$payload$", "").replace("$ip$", "").replace("$dnslog$", "").replace("$type$", "")

    if inject_type == 'header':
        hval = _replace_payload_vars(raw_payload, dic, now_random)
        header[header_key] = hval
        body = ""
        url = _replace_payload_vars(url, dic, now_random)
        url = url.replace("$payload$", "").replace("$ip$", "").replace("$dnslog$", "").replace("$type$", "")

    if inject_type == 'body':
        body = dic['body'].replace("$payload$", raw_payload)
        body = _replace_payload_vars(body, dic, now_random)
        url = _replace_payload_vars(url, dic, now_random)

    return body, header, body, url, display_payload


def _escape_js_string(value):
    """
    对即将写入 JS 字符串的值进行安全转义
    """
    if not isinstance(value, str):
        value = str(value)
    return value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t').replace('</', '<\\/')


def format_result(create_time, url, payload, req, http_type, ldap_rmi, res, similarity=-1):
    """
    生成一条检测记录的 HTML 数据块。
    返回的 <script> 标签会被 report.html 中的 JS 解析并渲染成表格。
    """
    data = {
        "create_time": str(create_time),
        "detail": {
            "addr": url,
            "payload": payload,
            "snapshot": [[req, res]],
            "extra": {
                "param": {
                    "key": str(http_type).upper(),
                    "ldap": ldap_rmi,
                    "value": ""
                }
            }
        },
        "ldap": ldap_rmi,
        "target": {
            "url": url,
            "params": [{
                "ldap": ldap_rmi,
                "path": [str(http_type).upper()]
            }]
        }
    }
    if similarity >= 0:
        data["similarity"] = similarity

    json_str = json.dumps(data, ensure_ascii=False)
    return f'<script class="web-vulns" type="application/json">{json_str}</script>'


def format_result_dnslog(data):
    """
    :data: [{"dnslog":"xxx","ip":"xxx","time":"xxx"},xxx]
    :return: <script class="dnslog-data" type="application/json">[...]</script>
    """
    return f'<script class="dnslog-data" type="application/json">{json.dumps(data, ensure_ascii=False)}</script>'


def format_local_dnslog(data):
    """
    处理本地 DNSLog 数据
    :data: [{'protocol': 'http', 'remote-address': 'IP', 'path': '/path', 'timestamp': '时间', 'method': 'GET', 'headers': {}}, ...]
    :return: [{"dnslog":"xxx","ip":"xxx","time":"xxx"},xxx]
    """
    result = []
    for req in data:
        tmp = {
            'ip': req.get('remote-address', ''),
            'time': req.get('timestamp', ''),
            'dnslog': req.get('path', '')
        }
        result.append(tmp)
    return result


def _ensure_result_dir():
    if not os.path.exists("result"):
        os.mkdir("result")


def _ensure_html_suffix(filename):
    if ".html" not in filename:
        filename += ".html"
    return filename


def _append_to_store(content, store_id, result_data):
    """
    将 result_data 追加到 HTML 中指定的隐藏数据容器中，保持数据顺序。
    如果容器不存在，则直接追加到 <body> 末尾（兼容旧模板）。
    """
    open_tag = f'<div id="{store_id}" style="display:none;">'
    close_tag = '</div>'
    if open_tag in content:
        start = content.find(open_tag) + len(open_tag)
        end = content.find(close_tag, start)
        if end != -1:
            return content[:end] + result_data + content[end:]
        return content.replace(open_tag, open_tag + result_data, 1)

    # 兼容旧模板：在 </body> 前插入
    if "</body>" in content:
        return content.replace("</body>", result_data + "</body>", 1)

    return content + result_data


def output_dnslog(in_path="template/dnslog.html", filename="", result_data=""):
    """
    输出 DNSLog 检测结果，保存至 result 文件夹。
    result_data 应为 <script class="dnslog-data" type="application/json">[...]</script>。
    """
    filename = _ensure_html_suffix(filename)
    _ensure_result_dir()

    if not os.path.exists(in_path):
        print(f"[!] 模板 {in_path} 识别失败")
        sys.exit()

    with open(in_path, "r", encoding="utf-8") as fp:
        template = fp.read()

    result_file = "result/" + filename
    if os.path.exists(result_file):
        with open(result_file, "r", encoding="utf-8") as fp:
            content = fp.read()
        content = _append_to_store(content, "dnslog-data-store", result_data)
    else:
        content = _append_to_store(template, "dnslog-data-store", result_data)

    with open(result_file, "w", encoding="utf-8") as fp:
        fp.write(content)


def output(in_path="template/report.html", filename="", result_data=""):
    """
    输出检测结果，保存至 result 文件夹。
    result_data 应为 <script class="web-vulns" type="application/json">{...}</script>。
    """
    filename = _ensure_html_suffix(filename)
    _ensure_result_dir()

    if not os.path.exists(in_path):
        print(f"[!] 模板 {in_path} 识别失败")
        sys.exit()

    with open(in_path, "r", encoding="utf-8") as fp:
        template = fp.read()

    result_file = "result/" + filename
    if os.path.exists(result_file):
        with open(result_file, "r", encoding="utf-8") as fp:
            content = fp.read()
        content = _append_to_store(content, "vuln-data-store", result_data)
    else:
        content = _append_to_store(template, "vuln-data-store", result_data)

    with open(result_file, "w", encoding="utf-8") as fp:
        fp.write(content)


def output_similarity_js(filename="", similarity_js=""):
    """
    相似度功能已内嵌在新版 report.html 中，此处保留空实现以兼容旧调用。
    """
    pass


if __name__ == '__main__':
    print(format_result_dnslog([{'ip': '46.232.120.227', 'time': '2023-08-18 10:13:38',
                                 'dnslog': '123.2357o713p27f4mxjk0k07js744929818d.oast.me'},
                                {'ip': '46.232.120.227', 'time': '2023-08-18 10:13:38',
                                 'dnslog': '233.2357o713p27f4mxjk0k07js744929818d.oast.me'}]))
