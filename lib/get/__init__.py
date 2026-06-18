# 作者：Diger_Young
# 版本：2026.06.18
import sys
import datetime
from urllib.parse import urlparse


def get_time_stamp(data):
    """
    将 Interactsh 返回的 ISO 时间转换为本地时间字符串
    :param data: 例如 2023-08-18T02:13:38.476037479Z
    :return: 例如 2023-08-18 10:13:38
    """
    # 去掉小数部分及末尾 Z
    data = data.split(".")[0].rstrip("Z")
    try:
        utc_date = datetime.datetime.strptime(data, "%Y-%m-%dT%H:%M:%S")
        local_date = utc_date + datetime.timedelta(hours=8)
        return datetime.datetime.strftime(local_date, "%Y-%m-%d %H:%M:%S")
    except Exception as e:
        print(f"[!] 时间识别失败: {e}")
        return data


def get_host(url):
    """
    获取 url 中的域名或 ip 信息
    :param url:
    :return:
    """
    parsed = urlparse(url)
    return parsed.hostname or ""


def get_port(url):
    """
    获取 url 中请求端口信息
    :param url:
    :return: 端口字符串，无端口时返回空字符串
    """
    parsed = urlparse(url)
    port = parsed.port
    return str(port) if port else ""


def get_path(url):
    """
    获取 url 中的路径信息（包含请求的参数及值）
    :param url:
    :return:
    """
    parsed = urlparse(url)
    result = parsed.path
    if parsed.query:
        result += "?" + parsed.query
    return result


def get_req(dic, line):
    """
    获取请求包中每行的信息
    :param dic:
    :param line:
    :return: dict()
    """
    result = dic
    line = line.replace("\r", "")
    if not line:
        return result

    # 请求行：METHOD path HTTP/x.x
    if line.startswith(("POST ", "GET ", "PUT ", "DELETE ", "PATCH ", "OPTIONS ", "HEAD ")):
        parts = line.split()
        if len(parts) >= 2:
            result['type'] = parts[0].lower()
            result['path'] = parts[1]
    elif line.lower().startswith("host:"):
        host_part = line.split(":", 1)[1].strip()
        result['host'] = get_host("http://" + host_part)
        result['port'] = get_port("http://" + host_part)
    elif ":" in line:
        # 其他请求头，按第一个冒号分割，保留后续所有内容
        key, value = line.split(":", 1)
        result['header'][key.strip()] = value.strip()

    return result


def _get_domain_from_unique_id(unique_id, server):
    """
    根据 unique-id 和 server 推断完整 dnslog 域名
    """
    if "." in unique_id:
        return unique_id
    return f"{unique_id}.{server.lstrip('.')}"


def get_dnslog(data, server="oast.me"):
    """
    :data: [{'protocol',xxxxx},{'protocol': '协议类型', 'unique-id': '...', 'full-id': '...', 'raw-request': '请求', 'raw-response': '回包', 'remote-address': 'IP地址', 'timestamp': '时间'}]
    :return: [{"dnslog":"xxx","ip":"xxx","time":"xxx"},xxx]
    """
    result = []
    for line in data:
        tmp = {
            'ip': line.get("remote-address", ""),
            'time': get_time_stamp(line.get("timestamp", "")),
        }
        full_id = line.get('full-id', '')
        unique_id = line.get('unique-id', '')

        # 跳过无效数据
        if not full_id or full_id.startswith("_"):
            continue

        # 若 full-id 已包含点，则直接使用；否则按 server 拼接
        if "." in full_id:
            tmp['dnslog'] = full_id
        else:
            tmp['dnslog'] = f"{full_id}.{_get_domain_from_unique_id(unique_id, server)}"

        result.append(tmp)
    return result


if __name__ == '__main__':
    print(get_path("http://127.0.0.1:8090/123"))
    print(get_port("http://127.0.0.1:8090/123"))
    print(get_host("http://127.0.0.1:8090/123"))
