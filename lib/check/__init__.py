# 作者：Diger_Young
# 版本：2026.06.18
import copy
import time
import requests
import os
import random
from urllib.parse import quote
from difflib import SequenceMatcher
import lib.fread as Fread
import lib.format as Format
import lib.get as Get
from lib.interactsh import Interactsh
from lib.local_dnslog import LocalHTTPServer


CHARSET = list('httpsgithubsmallfox233')


def random_str():
    """随机子域名前缀"""
    length = random.randint(7, 9)
    return ''.join(random.choices(CHARSET, k=length))


class Check:
    def __init__(self, dic_origin):
        """
        :param dic_origin: {'header': {'User-Agent': 'xxx'}, 'path': 'x', 'host': 'xx', 'body': ''
                            , 'port': '', 'dnslog': True|False, 'timeout': x, 'ldap_rmi': '', 'payload': '',
                            'type': 'post|get', 'file': 'xxx.txt', 'protocol': 'http', 'proxy': {'http': '',
                            'https': ''}, 'url': 'xxx'}
        """
        self.dic_origin = dic_origin

    def _msg(self):
        """打印提示"""
        if self.dic_origin['proxy']['http'] and "http" in self.dic_origin['proxy']['http']:
            print("[+] 代理开启：" + self.dic_origin['proxy']['http'])
        if self.dic_origin['proxy']['https'] and "https" in self.dic_origin['proxy']['https']:
            print("[+] 代理开启：" + self.dic_origin['proxy']['https'])
        print("[+] 测试URL：" + self.dic_origin['url'])
        print("[+] 请求类型：" + self.dic_origin['type'].upper())
        print("[+] 提示：若程序在某个 payload 中断一段时间，该 payload 可能触发了漏洞")
        print("[+] 测试的 payload 如下：")
        print()

    def _build_ldap_rmi_display(self, dic, now_random):
        """构造用于报告展示的回调地址"""
        if dic.get('local'):
            return dic.get('ldap', '')
        if 'rmi' in dic:
            return f"{now_random}.{dic['rmi']}"
        if 'ldap' in dic:
            return f"{now_random}.{dic['ldap']}"
        if 'custom_dnslog' in dic:
            return f"{now_random}.{dic['custom_dnslog']}"
        return ""

    @staticmethod
    def _get_current_inject_type(dic):
        """根据用户指定的 -p 参数返回当前注入方式"""
        param_name = dic.get('param_name', '')
        if not param_name:
            return 'body'
        p = param_name.strip().lower()
        if p == 'cookie':
            return 'cookie'
        if p.startswith('header:'):
            return 'header'
        return 'url'

    def _check(self):
        """检测漏洞"""
        # 深拷贝配置，避免污染原始字典
        dic = copy.deepcopy(self.dic_origin)

        dnslog_html_flag = False
        req = ""
        res = ""
        result_dnslog = ""
        local_server = None
        oob = None

        if dic.get('local', False):
            local_server = LocalHTTPServer(port=dic.get('local_port', 8080))
            dic['ldap'] = local_server.start()
        else:
            oob = Interactsh()

        data_lis = Fread.fread_payload(dic['file'])
        current_inject = self._get_current_inject_type(dic)

        # 根据当前注入方式过滤 payload
        original_count = len(data_lis)
        data_lis = [(p, types) for p, types in data_lis if current_inject in types]
        filtered_count = len(data_lis)

        if filtered_count == 0:
            print(f"[!] 当前注入方式 '{current_inject}' 没有可用的 payload，请检查模板标记或 -p 参数")
            return

        if filtered_count < original_count:
            print(f"[+] 注入方式：{current_inject}，已从 {original_count} 个 payload 过滤为 {filtered_count} 个")
        else:
            print(f"[+] 注入方式：{current_inject}，共 {filtered_count} 个 payload")

        response = ""
        result_data = ""
        all_responses = []

        if "http://" not in str(dic['url']) and "https://" not in str(dic['url']):
            print("[!] 请在该 URL 中添加 http:// 或 https:// 协议头信息")
            return

        dic['create_time'] = str(time.time()).replace(".", "")[:13]
        if 'Content-Type' not in dic['header']:
            dic['header']['Content-Type'] = 'application/json'

        print()

        # DNSLog 资源申请
        try:
            if dic['dnslog'] and 'custom_dnslog' not in dic and not dic.get('local', False):
                dic['ldap'], flag = oob.build_request()
                if not flag:
                    print("[!] 无法获取 DNSLog 资源，检测终止")
                    return
        except Exception as e:
            print(f"[!] DNSLog 资源申请异常: {e}")
            return

        self._msg()

        local_req_count = 0
        valid_count = 0

        requests.packages.urllib3.disable_warnings()

        for i in range(len(data_lis)):
            result_dnslog = ""
            dic['url'] = self.dic_origin['url']
            dic['body'] = self.dic_origin['body']
            dic['path'] = self.dic_origin['path']
            dic['payload'] = data_lis[i][0]
            now_random = random_str()

            if not dic['port']:
                dic['port'] = Get.get_port(dic['url'])

            raw_payload = dic['payload'].strip()
            if not raw_payload:
                continue

            try:
                body, header, _, url, display_payload = Format.format_payload(dic, now_random)
            except Exception as e:
                print(f"[!] Payload 格式化失败: {e}")
                continue

            valid_count += 1
            print(f"\n[+] 序号：{valid_count}")
            print(f"[+] Payload: {display_payload}")

            ldap_rmi_display = self._build_ldap_rmi_display(dic, now_random)

            try:
                if str(dic['type']).lower() == "get":
                    get_url = url
                    if '?' in get_url:
                        base_url, query_string = get_url.split('?', 1)
                        encoded_query = quote(query_string, safe='=&')
                        get_url = base_url + '?' + encoded_query
                    response = requests.get(
                        get_url, headers=header, timeout=dic['timeout'],
                        proxies=dic['proxy'], verify=False
                    )
                elif dic['type'] == 'post':
                    response = requests.post(
                        url, data=body, headers=header,
                        timeout=dic['timeout'], proxies=dic['proxy'], verify=False
                    )

                print(f"[+] 响应时长：{response.elapsed.total_seconds()} 秒")
                print(f"[+] 状态码：{response.status_code}  响应体大小：{len(response.text)} 字节")

                resp_text = response.text.strip()
                all_responses.append({
                    'index': valid_count,
                    'payload': display_payload,
                    'status_code': response.status_code,
                    'resp_text': resp_text,
                    'resp_size': len(resp_text)
                })

                req = Format.format_req(dic)
                res = Format.format_res(response)

                if dic.get('local', False):
                    local_reqs = local_server.get_requests()
                    new_count = len(local_reqs) - local_req_count
                    if new_count > 0:
                        print(f"[*] 本地服务器新收到 {new_count} 个请求:")
                        for lr in local_reqs[local_req_count:]:
                            print(f"    [{lr['timestamp']}] {lr['remote-address']} -> {lr['method']} {lr['path']}")
                        local_req_count = len(local_reqs)
                    elif i % 5 == 0:
                        print(f"[*] 本地服务器累计收到 {len(local_reqs)} 个请求")

                result_data = Format.format_result(
                    create_time=dic['create_time'], url=dic['url'],
                    http_type=dic['type'], ldap_rmi=ldap_rmi_display,
                    payload=display_payload, req=req, res=res
                )
                Format.output(filename=Get.get_host(dic['url']), result_data=result_data)

                if dic['dnslog'] or dic.get('local', False):
                    if dic.get('local', False):
                        time.sleep(2)
                        result_dnslog = local_server.poll()
                        if result_dnslog:
                            result_dnslog = Format.format_local_dnslog(result_dnslog)
                    else:
                        result_dnslog = Get.get_dnslog(oob.poll(), server=oob.server)

                    if result_dnslog:
                        result_dnslog = Format.format_result_dnslog(result_dnslog)
                        Format.output_dnslog("template/dnslog.html", Get.get_host(dic['url']) + "_dnslog.html",
                                             result_dnslog)
                        dnslog_html_flag = True

            except requests.exceptions.ConnectionError:
                print(f"\n[!] 连接 {dic['url']} 失败\n")
            except requests.exceptions.ReadTimeout:
                req = Format.format_req(dic)
                res = f"请求超时，当前请求超时时长设置为 {dic['timeout']} 秒"
                print(f"[!] {res}")
                print(f"[+] Payload: {display_payload}")
                result_data = Format.format_result(
                    create_time=dic['create_time'], url=dic['url'],
                    http_type=dic['type'], ldap_rmi=ldap_rmi_display,
                    payload=display_payload, req=req, res=res
                )
                Format.output(filename=Get.get_host(dic['url']), result_data=result_data)
                continue
            except Exception as e:
                print(f"\n[!] 请求异常: {e}\n")

        # 相似度计算
        similarity_results = []
        if len(all_responses) >= 2:
            size_groups = {}
            for r in all_responses:
                size_groups.setdefault(r['status_code'], []).append(r)

            baseline_group = max(size_groups.items(), key=lambda x: len(x[1]))[1]
            baseline_group.sort(key=lambda x: x['resp_size'])
            baseline_text = baseline_group[len(baseline_group) // 2]['resp_text']
            baseline_status = baseline_group[0]['status_code']

            for r in all_responses:
                if r['resp_text'] == baseline_text and r['status_code'] == baseline_status:
                    similarity = 100.0
                elif r['status_code'] != baseline_status:
                    similarity = 0.0
                else:
                    similarity = round(SequenceMatcher(None, baseline_text, r['resp_text']).ratio() * 100, 1)

                similarity_results.append({
                    'index': r['index'],
                    'similarity': similarity,
                    'status_code': r['status_code'],
                    'resp_size': r['resp_size'],
                    'payload': r['payload']
                })

            similarity_results.sort(key=lambda x: x['similarity'])

            print("\n[+] ===== 响应相似度分析 =====")
            print(f"[*] 基准响应: 状态码={baseline_status}, 响应体大小={len(baseline_text)} 字节")
            print(f"[*] 共 {len(all_responses)} 个响应，按相似度升序排列（差异大的在前）：")
            for sr in similarity_results:
                if sr['similarity'] < 50:
                    marker = " <<< 差异很大，可能有效"
                elif sr['similarity'] < 80:
                    marker = " <<< 差异较大，可能有效"
                elif sr['similarity'] < 95:
                    marker = " <<< 有差异"
                else:
                    marker = ""
                print(f"    序号#{sr['index']}  |  状态码: {sr['status_code']}  |  大小: {sr['resp_size']}B  |  相似度: {sr['similarity']}%{marker}")
            print("[+] ==========================\n")

            # 相似度已直接写入每条检测记录的 similarity 字段，新版 report.html 会自动渲染
            pass

        print("[+] 检测结束")
        print("[+] 检测结果已保存至 result/" + Get.get_host(dic['url']) + ".html 文件中")
        if dnslog_html_flag:
            print("[+] DNSLog 回显结果已保存至 result/" + Get.get_host(dic['url']) + "_dnslog.html 文件中")

        if local_server:
            total_reqs = local_server.get_requests()
            if total_reqs:
                print(f"\n[*] 本地模式总结: 累计收到 {len(total_reqs)} 个来自目标的请求")
                for lr in total_reqs:
                    print(f"    [{lr['timestamp']}] {lr['remote-address']} -> {lr['method']} {lr['path']}")
            else:
                print("\n[!] 本地模式总结: 未收到目标的任何请求，可能未触发漏洞")
            local_server.stop()

    def _check_request(self):
        """根据请求包进行检测"""
        if not os.path.exists(self.dic_origin['request']):
            print(f"[!]: 文件 {self.dic_origin['request']} 不存在")
            return
        self.dic_origin = Fread.fread_request(self.dic_origin)
        self._check()

    def _check_multiple(self, target):
        """检测多个目标 URL"""
        for url in target:
            if url:
                self.dic_origin['url'] = url
                self._check()
