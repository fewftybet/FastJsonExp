# 作者：小狐狸FM
# 版本：2023.08.17
import os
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
    读取 payload 内容，# 为注释符号
    :param path:
    :return: list
    """
    if not os.path.exists(path):
        print(f"[!] 文件 {path} 不存在")
        sys.exit()

    with open(path, "r", encoding='utf-8') as fp:
        return _clean_lines(fp.read(), strip_spaces=False)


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
