# 作者：Diger_Young
# 版本：2026.06.18
import os
import re
import sys
from lib.get import get_req, get_host
from lib.format import format_path


def _clean_lines(text, strip_spaces=False):
    """
    通用行清理：按行分割并去除注释。
    payload 中可能包含合法空格，因此默认只 strip 不去除行内空格。
    """
    lines = text.split("\n")
    result = []
    for line in lines:
        # 去除注释
        line = line.split("#")[0]
        if strip_spaces:
            line = line.replace(" ", "")
        else:
            line = line.strip()
        if line:
            result.append(line)
    return result


def fread_url(path):
    """
    批量读取文件中的 url 信息，文件必须一行一个 url
    :param path:
    :return:
    """
    if not os.path.exists(path):
        print(f"[!] 文件 {path} 不存在")
        sys.exit()

    with open(path, "r", encoding='utf-8') as fp:
        return _clean_lines(fp.read(), strip_spaces=True)


def fread_payload(path='template/fastjson.txt'):
    """
    读取 payload 内容，# 为注释符号。
    支持在注释中标记注入方式：#inject:body,url,header,cookie
    未标记时默认所有注入方式均适用（向后兼容）。
    :param path:
    :return: [(payload, [inject_types, ...]), ...]
    """
    if not os.path.exists(path):
        print(f"[!] 文件 {path} 不存在")
        sys.exit()

    with open(path, "r", encoding='utf-8') as fp:
        lines = fp.read().split("\n")

    result = []
    for line in lines:
        line = line.strip()
        if not line:
            continue

        # 分离 payload 与注释
        if "#" in line:
            payload, comment = line.split("#", 1)
            payload = payload.strip()
            comment = comment.strip()
        else:
            payload = line
            comment = ""

        if not payload:
            continue

        # 默认所有注入方式都支持，保证旧格式兼容
        inject_types = ["body", "url", "header", "cookie"]

        if comment:
            # 显式标记：#inject:body,url 或 #inject: url, header
            m = re.search(r'inject[:：]\s*([a-zA-Z]+(?:\s*,\s*[a-zA-Z]+)*)', comment)
            if m:
                types = [t.strip().lower() for t in m.group(1).split(",")]
                types = [t for t in types if t]
                if types:
                    inject_types = types
            else:
                # 通过注释关键字做向后兼容的推断
                cmt_upper = comment.upper()
                if "GET参数" in comment or ("GET" in cmt_upper and "POST" not in cmt_upper):
                    inject_types = ["url"]
                elif "POST FORM" in comment:
                    inject_types = ["body", "url"]
                elif "POST JSON BODY" in comment:
                    inject_types = ["body"]
                elif "COOKIE" in cmt_upper:
                    inject_types = ["cookie"]
                elif "AUTHORIZATION" in cmt_upper or "HEADER" in cmt_upper:
                    inject_types = ["header"]

        result.append((payload, inject_types))

    return result


def fread_request(dic):
    """
    读取请求包的内容
    :param dic:
    :return: dict()
    """
    request_path = dic['request']
    if not os.path.exists(request_path):
        print(f"[!] 文件 {request_path} 不存在")
        sys.exit()

    with open(request_path, "r", encoding='utf-8') as fp:
        raw = fp.read().lstrip().rstrip()

    # 按空行分割 header 与 body，优先处理 \r\n\r\n
    if "\r\n\r\n" in raw:
        header_part, body_part = raw.split("\r\n\r\n", 1)
        header_lines = header_part.split("\r\n")
    elif "\n\n" in raw:
        header_part, body_part = raw.split("\n\n", 1)
        header_lines = header_part.split("\n")
    else:
        header_lines = raw.split("\n")
        body_part = ""

    result = dic
    for line in header_lines:
        result = get_req(result, line)

    result['body'] = body_part
    result['path'] = format_path(result['path'])

    # 设置目标 URL（若 path 中不含 $payload$，直接拼接）
    if '$payload$' not in result['path']:
        if result['port']:
            result['url'] = f"{result['protocol']}://{result['host']}:{result['port']}{result['path']}"
        else:
            result['url'] = f"{result['protocol']}://{result['host']}{result['path']}"

    result['host'] = get_host(result['url'])
    return result


def fread_user_agent(path='/template/user-agent.txt'):
    """
    读取 user-agent 文件，转换为列表存储
    """
    with open(path, 'r', encoding='utf-8') as fp:
        return [line.strip() for line in fp.read().split("\n") if line.strip()]
