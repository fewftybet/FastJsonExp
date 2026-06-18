# 作者：Diger_Young
# 版本：2026.06.18
# 项目: https://github.com/smallfox233/JsonExp
import argparse
import os
import random
import sys

from lib.check import Check
import lib.fread as Fread
import lib.format as Format
import lib.get as Get


def _parse_bool_arg(value):
    """
    解析用户传入的布尔类参数值
    支持 true/false/1/0/yes/no（忽略大小写）
    """
    if value is None:
        return False
    value = str(value).lower().strip()
    if value in ('true', '1', 'yes', 'y'):
        return True
    if value in ('false', '0', 'no', 'n'):
        return False
    # 其他值视为需要自定义的字符串（如自定义 dnslog 域名）
    return value


if __name__ == '__main__':
    # 以脚本所在目录为基准定位模板文件
    base_dir = os.path.dirname(os.path.abspath(__file__))
    template_dir = os.path.join(base_dir, 'template')

    dic_origin = {
        'header': {},
        'path': "",
        'host': "",
        'body': "",
        'port': "",
        'dnslog': False,
        'timeout': 10,
        'ldap_rmi': "",
        'payload': "",
        'type': "post",
        'file': os.path.join(template_dir, "fastjson.txt"),
        'protocol': "http",
        'proxy': {'http': '', 'https': ''},
        'local': False,
        'local_port': 8080,
    }

    user_agent_path = os.path.join(template_dir, "user-agent.txt")
    user_agent_list = Fread.fread_user_agent(user_agent_path)
    if user_agent_list:
        dic_origin['header']['User-Agent'] = random.choice(user_agent_list)

    arg = argparse.ArgumentParser(
        description="功能：批量检测是否存在 fastjson/jackson 漏洞（未使用 -f 时，默认检测 fastjson）",
        prog="-u [目标] -l [LDAP地址]\nusage: -uf [url.txt] -l [LDAP地址]\nusage: -req [request.txt] -l [LDAP地址]\n\n"
    )

    arg.add_argument('-uf', '--urlfile', help="[可选] 指定批量目标（文本路径）\n")
    arg.add_argument('-u', '--url', help="[可选] 指定目标\n\n")
    arg.add_argument('-req', '--request', help="[可选] 指定请求包，默认为 http 协议发送请求\n")
    arg.add_argument('-to', '--timeout', help="[非必须] 指定请求超时时长，默认为10秒\n")
    arg.add_argument('-f', '--file', help="[非必须] 指定payload（文本路径），默认为 template/fastjson.txt\n")
    arg.add_argument('-t', '--type', help="[非必须] 指定请求类型为 get 或 post，默认为 post\n")
    arg.add_argument('-c', '--cookie', help="[非必须] 设置 cookie 值，默认为空\n")
    arg.add_argument('-l', '--ldap', help="[可选] 指定 ldap 地址，ip:端口/路径 或 域名:端口/路径\n")
    arg.add_argument('-r', '--rmi', help="[可选] 指定 rmi 地址，ip:端口 或 域名:端口\n")
    arg.add_argument('-pro', '--protocol', help="[可选] 指定请求包的协议类型，需结合 -req 参数使用，默认为 http\n")
    arg.add_argument('-proxy', '--proxy', help="[可选] 设置代理，例：--proxy http://127.0.0.1:8080\n")
    arg.add_argument('-dnslog', '--dnslog', help="[可选] 申请 dnslog 地址进行检测（需挂全局代理），例：-u 目标 --dnslog true\n")
    arg.add_argument('-local', '--local', help="[可选] 本地模式/内网模式，在本地启动 HTTP 服务接收请求，例：-u 目标 --local true\n")
    arg.add_argument('-port', '--port', help="[非必须] 本地 HTTP 服务端口，默认为 8080\n")
    arg.add_argument('-p', '--param', help="[非必须] 指定要替换的 URL 参数名，例：-p auth 将 payload 注入到 auth 参数中\n")

    args = arg.parse_args()

    # 无参数时打印帮助
    if len(sys.argv) == 1:
        arg.print_help()
        sys.exit()

    # 参数检测
    if args.url is None and args.urlfile is None and args.request is None:
        print("\n[!] 缺少 -u 参数、-uf 参数、-req 指定目标")
        sys.exit()

    has_ldap = args.ldap is not None
    has_rmi = args.rmi is not None
    dnslog_value = _parse_bool_arg(args.dnslog)
    local_value = _parse_bool_arg(args.local)

    has_dnslog = dnslog_value is True or (isinstance(dnslog_value, str) and dnslog_value)
    has_local = local_value is True or (isinstance(local_value, str) and local_value)

    if not (has_ldap or has_rmi or has_dnslog or has_local):
        print("\n[!] 请使用 -l 指定 ldap 地址，-r 指定 rmi 地址，--dnslog 申请资源（需挂全局代理），或 --local 启动本地服务")
        sys.exit()

    modes = [has_ldap, has_rmi, has_dnslog, has_local]
    if sum(modes) > 1:
        print("\n[!] 参数 -l、参数 -r、-dnslog 和 -local 参数请选择其一")
        sys.exit()

    # 赋值
    if args.urlfile is not None:
        dic_origin['urlfile'] = str(args.urlfile)
    if args.url is not None:
        dic_origin['url'] = str(args.url)
        dic_origin['host'] = Get.get_host(dic_origin['url'])
        dic_origin['path'] = Format.format_path(Get.get_path(dic_origin['url']))
    if args.request is not None:
        dic_origin['request'] = str(args.request)
    if args.file is not None:
        dic_origin['file'] = str(args.file)
    if args.type is not None:
        dic_origin['type'] = str(args.type).lower()
    if args.ldap is not None:
        dic_origin['ldap'] = str(args.ldap)
    if args.rmi is not None:
        dic_origin['rmi'] = str(args.rmi)

    # dnslog 参数处理：true 开启；其他字符串视为自定义 dnslog 域名
    if args.dnslog is not None:
        parsed = _parse_bool_arg(args.dnslog)
        if parsed is True:
            dic_origin['dnslog'] = True
        elif isinstance(parsed, str):
            dic_origin['dnslog'] = True
            dic_origin['custom_dnslog'] = parsed
        else:
            dic_origin['dnslog'] = False

    if args.protocol is not None:
        dic_origin['protocol'] = str(args.protocol).lower().replace("://", "")
    if args.cookie is not None:
        dic_origin['header']['Cookie'] = str(args.cookie)
    if args.timeout is not None:
        dic_origin['timeout'] = int(args.timeout)
    if args.proxy is not None:
        dic_origin['proxy']['http'] = str(args.proxy)
        dic_origin['proxy']['https'] = str(args.proxy)

    # local 参数处理
    if args.local is not None:
        parsed = _parse_bool_arg(args.local)
        if parsed is True:
            dic_origin['local'] = True
        elif isinstance(parsed, str):
            # 允许 --local http://ip:port 指定回调地址（扩展用法）
            dic_origin['local'] = True
        else:
            dic_origin['local'] = False
        if args.port is not None:
            dic_origin['local_port'] = int(args.port)

    if args.param is not None:
        dic_origin['param_name'] = str(args.param)

    c = Check(dic_origin)

    if 'url' in dic_origin:
        print("[+] 单个URL检测中......")
        c._check()
    if 'request' in dic_origin:
        print("[+] 导入请求包" + dic_origin['request'] + "中......")
        print("[+] 未使用 -pro 或 --protocol 参数指定协议类型时，默认采用 http")
        c._check_request()
    if 'urlfile' in dic_origin:
        print("[+] 批量检测中......")
        c._check_multiple(Fread.fread_url(dic_origin['urlfile']))
