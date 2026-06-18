# 作者：小狐狸FM
# 版本：2024.07.12
import time
import requests
import os
import random
from urllib.parse import quote
from difflib import SequenceMatcher
import lib.fread as Fread
import lib.format as Format
import lib.get as Get
from lib.interactsh import *
from lib.local_dnslog import *


def random_str():
    len = random.randint(7, 9)
    lis = ['h', 't', 't', 'p', 's', 'g', 'i', 't', 'h', 'u', 'b', 'c', 'o', 'm', 's', 'm', 'a', 'l', 'l', 'f', 'o', 'x',
           '2', '3', '3']
    return ''.join(random.sample(lis, len))



class Check:
    def __init__(self, dic_origin):
        '''
        :param dic_origin: {'header': {'User-Agent': 'xxx'}, 'path': 'x', 'host': 'xx', 'body': ''
                            , 'port': '', 'dnslog': True|False, 'timeout': x, 'ldap_rmi': '', 'payload': '',
                            'type': 'post|get', 'file': 'xxx.txt', 'protocol': 'http', 'proxy': {'http': '',
                            'https': ''}, 'url': 'xxx'}
        '''
        self.dic_origin = dic_origin

    def _msg(self):
        '''
        打印提示
        '''
        # 消息提示
        if self.dic_origin['proxy']['http'] != '' and "http" in self.dic_origin['proxy']['http']:  # 存在http代理地址时
            # time.sleep(1)
            print("[+] 代理开启：" + self.dic_origin['proxy']['http'])
        if self.dic_origin['proxy']['https'] != '' and "https" in self.dic_origin['proxy']['https']:  # 存在https代理地址时
            # time.sleep(1)
            print("[+] 代理开启：" + self.dic_origin['proxy']['https'])
        print("[+] 测试URL：" + self.dic_origin['url'])
        print("[+] 请求类型：" + self.dic_origin['type'].upper())
        print("[+] 提示：若程序在某个payload中断一段时间，该payload可能触发了漏洞, 可复制payload至本地修改子域名检测")
        print("[+] 测试的payload如下：")
        print()

    def _check(self):
        '''
        检测漏洞
        '''
        dic = dict()
        dic = self.dic_origin
        # 定义
        dnslog_html_flag = False #是否输出了dnslog文件
        req = ""
        res = ""
        result_dnslog = ""
        local_server = None  # 本地服务器实例

        if self.dic_origin.get('local', False):  # 本地模式时
            local_server = LocalDNSServer(port=self.dic_origin.get('local_port', 8080))
            dic['ldap'] = local_server.start()  # 获取本地服务地址
        else:
            oob = Interactsh()  # 实例化

        data_lis = Fread.fread_payload(dic['file'])  # 读取payload
        # print(data_lis)

        ldap_rmi = ""  # ldap/rmi请求地址
        response = ""  # 返回包
        result_data = ""  # report.html末尾的json数据
        all_responses = []  # 存储所有响应用于相似度计算 [{payload, response_text, status_code, similarity}]
        # 请求地址检测
        if "http://" not in str(dic['url']) and "https://" not in str(dic['url']):
            print("[!] 请在该URL中添加http://或https://协议头信息")
            return
        # 时间戳设置，共13位
        dic['create_time'] = str(time.time())  # 获取当前时间至1970年1月1日的秒数
        dic['create_time'] = dic['create_time'].replace(".", "")[:13:]  # 保留整数部分,及小数的3位，共13位
        if 'Content-Type' not in dic['header']:  # mime类型设置
            dic['header']['Content-Type'] = 'application/json'
        # print(header)
        print()
        # DNSLog资源申请
        try:
            if self.dic_origin['dnslog'] and 'custom_dnslog' not in self.dic_origin and not self.dic_origin.get('local', False):  # 需要自动申请地址时
                dic['ldap'], flag = oob.build_request()  # 申请地址
                if flag == False:  # 无法获取申请的资源时
                    return
        except:
            return
        # 测试
        # requests.get("http://"+"123"+dic['ldap'])
        # requests.get("http://" + "233" + dic['ldap'])
        # print(oob.verify("23"))
        # return

        self._msg() #发送提示
        
        local_req_count = 0  # 已记录的本地请求数量
        valid_count = 0  # 有效payload计数器

        for i in range(len(data_lis)):  # 逐个发送报文
            # print(self.dic_origin['body'])
            # break
            # 赋值还原
            result_dnslog = ""
            dnslog_flag = False
            dic['url'] = self.dic_origin['url']
            dic['body'] = self.dic_origin['body']
            dic['path'] = self.dic_origin['path']
            dic['payload'] = data_lis[i]
            now_random = random_str()  # 随机7-9位数字+字母
            if dic['port'] == "":  # 端口空值检测
                dic['port'] = Get.get_port(dic['url'])
            # print(dic)
            # payload格式替换
            now_payload,header,body,url = Format.format_payload(dic, now_random)
            # 构造显示用的真实payload（替换了$type$和$ip$后的实际内容）
            raw_payload = dic['payload'].strip()  # 去除空白
            if raw_payload:  # 非空时才替换
                if 'ldap' in dic:
                    display_payload = raw_payload.replace('$type$', 'ldap').replace('$ip$', now_random + "." + dic['ldap'])
                elif 'rmi' in dic:
                    display_payload = raw_payload.replace('$type$', 'rmi').replace('$ip$', now_random + "." + dic['rmi'])
                else:
                    display_payload = raw_payload
            else:
                display_payload = "[空行/注释，已跳过]"
                # 空payload直接跳过
                continue

            valid_count += 1
            # print(dic['url'])
            # break
            # 消息提示
            print("\n[+] 序号：" + str(valid_count))
            print("[+] Payload: " + display_payload)
            # print(body)
            # break
            # print(dic['protocol']+ "://"+dic['host']+dic['path'])
            # 发包
            try:  # 异常检测
                # 提交表单
                if str(self.dic_origin['type']).lower() == "get":  # 请求类型get
                    requests.packages.urllib3.disable_warnings() # 取消request报错回显信息
                    # GET请求需要对payload进行URL编码
                    get_url = url
                    # 如果url中有?，需要对?后面的payload部分进行编码
                    if '?' in get_url:
                        base_url, query_string = get_url.split('?', 1)
                        # 对查询字符串进行URL编码
                        encoded_query = quote(query_string, safe='=&')
                        get_url = base_url + '?' + encoded_query
                    response = requests.get(get_url , headers=header, timeout=self.dic_origin['timeout'],
                                            proxies=self.dic_origin['proxy'],verify=False)  # 发送请求
                elif self.dic_origin['type'] == 'post':  # 请求类型post
                    requests.packages.urllib3.disable_warnings()  # 取消request报错回显信息
                    response= requests.post(url, data=body, headers=header,
                                             timeout=self.dic_origin['timeout'], proxies=self.dic_origin['proxy'],verify=False)  # 发送请求
                # print(response.json())
                print("[+] 响应时长：",response.elapsed.total_seconds(),"秒")
                print(f"[+] 状态码：{response.status_code}  响应体大小：{len(response.text)} 字节")

                # 收集响应体用于相似度计算
                resp_text = response.text.strip()
                all_responses.append({
                    'index': valid_count,
                    'payload': display_payload,
                    'status_code': response.status_code,
                    'resp_text': resp_text,
                    'resp_size': len(resp_text)
                })

                # 请求包数据处理
                req = Format.format_req(dic)
                # 返回包数据处理
                res = Format.format_res(response)
                # 本地模式特殊显示
                if self.dic_origin.get('local', False):
                    # 获取本地服务器接收到的请求
                    local_reqs = local_server.get_requests()
                    new_count = len(local_reqs) - local_req_count
                    if new_count > 0:
                        print(f"[*] 本地服务器新收到 {new_count} 个请求:")
                        for lr in local_reqs[local_req_count:]:
                            print(f"    [{lr['timestamp']}] {lr['remote-address']} -> {lr['method']} {lr['path']}")
                        local_req_count = len(local_reqs)
                    elif i % 5 == 0:  # 每5个payload显示一次服务器状态
                        total = len(local_reqs)
                        print(f"[*] 本地服务器累计收到 {total} 个请求")
                # print()
                # print(req)
                # print()
                # 结果保存
                result_data = Format.format_result(create_time=dic['create_time'], url=dic['url'],
                                                   http_type=dic['type'],
                                                   ldap_rmi=now_random + "." + dic['ldap_rmi'], payload=now_payload,
                                                   req=req, res=res)
                Format.output(filename=Get.get_host(dic['url']), result_data=result_data)

                # Dnslog模式数据存储
                if dic['dnslog'] or self.dic_origin.get('local', False):
                    if self.dic_origin.get('local', False):  # 本地模式时
                        # 等待短暂延迟让请求到达
                        time.sleep(2)
                        result_dnslog = local_server.poll()
                        if result_dnslog != []:
                            result_dnslog = Format.format_local_dnslog(result_dnslog)  # 本地模式数据格式转换
                    else:
                        result_dnslog = Get.get_dnslog(oob.poll())  # 获取结果集

                    if result_dnslog != []:  # 存在结果时
                        result_dnslog = Format.format_result_dnslog(result_dnslog)  # 对结果集进行格式化处理
                        Format.output_dnslog("template/dnslog.html", Get.get_host(dic['url']) + "_dnslog.html",
                                             result_dnslog)
                        dnslog_html_flag = True #标记输出了dnslog文件


            except requests.exceptions.ConnectionError as e:  # 连接失败
                print("\n[!] 连接" + dic['url'] + "失败\n")

            except requests.exceptions.ReadTimeout as e:  # 请求超时
                # print("\n[!] 请求超时，请检测DNSlog/LDAP是否已成功检测")
                # print("[!] 当前超时时长设置为"+ str(dic['timeout']) +"，可使用-to参数设置请求超时时长\n")
                # 请求包数据处理
                req = Format.format_req(dic)
                # 返回包数据处理
                res = '请求超时,当前请求超时时长设置为' + str(dic['timeout'] )+ "秒"
                print("[!] " + str(res))
                print("[+] Payload: " + display_payload)
                # 结果保存
                result_data = Format.format_result(create_time=dic['create_time'], url=dic['url'],
                                                   http_type=dic['type'],
                                                   ldap_rmi=now_random + "." + dic['ldap_rmi'], payload=now_payload,
                                                   req=req, res=res)
                Format.output(filename=Get.get_host(dic['url']), result_data=result_data)
                continue
            # break

        # 相似度计算：找出最相似的响应作为基准，计算每个响应的相似度
        similarity_results = []
        if len(all_responses) >= 2:
            # 按响应体大小分组，找出最常见的响应体大小作为基准
            size_groups = {}
            for r in all_responses:
                key = r['status_code']
                size_groups.setdefault(key, [])
                size_groups[key].append(r)

            # 找出数量最多的状态码分组作为基准
            baseline_group = max(size_groups.items(), key=lambda x: len(x[1]))[1]

            # 从基准组中选一个响应体长度中位的作为基准文本
            baseline_group.sort(key=lambda x: x['resp_size'])
            baseline_text = baseline_group[len(baseline_group) // 2]['resp_text']

            for r in all_responses:
                if r['resp_text'] == baseline_text and r['status_code'] == baseline_group[0]['status_code']:
                    r['similarity'] = 100.0
                elif r['status_code'] != baseline_group[0]['status_code']:
                    r['similarity'] = 0.0
                else:
                    similarity = SequenceMatcher(None, baseline_text, r['resp_text']).ratio() * 100
                    r['similarity'] = round(similarity, 1)

                similarity_results.append({
                    'index': r['index'],
                    'similarity': r['similarity'],
                    'status_code': r['status_code'],
                    'resp_size': r['resp_size'],
                    'payload': r['payload']
                })

            # 按相似度升序排序（差异大的排前面，这些是可能有效的payload）
            similarity_results.sort(key=lambda x: x['similarity'])

            print("\n[+] ===== 响应相似度分析 =====")
            print(f"[*] 基准响应: 状态码={baseline_group[0]['status_code']}, 响应体大小={len(baseline_text)} 字节")
            print(f"[*] 共 {len(all_responses)} 个响应，按相似度升序排列（差异大的在前）：")
            for sr in similarity_results:
                marker = ""
                if sr['similarity'] < 50:
                    marker = " <<< 差异很大，可能有效"
                elif sr['similarity'] < 80:
                    marker = " <<< 差异较大，可能有效"
                elif sr['similarity'] < 95:
                    marker = " <<< 有差异"
                print(f"    序号#{sr['index']}  |  状态码: {sr['status_code']}  |  大小: {sr['resp_size']}B  |  相似度: {sr['similarity']}%{marker}")
            print("[+] ==========================\n")

            # 生成相似度JS脚本并注入到HTML中
            similarity_js = Format.format_similarity_js(similarity_results)
            Format.output_similarity_js(filename=Get.get_host(dic['url']), similarity_js=similarity_js)

        print("[+] 检测结束")
        print("[+] 检测结果已保存至result/" + Get.get_host(dic['url']) + ".html文件中")
        if dnslog_html_flag:
            print("[+] DNSLog回显结果已保存至result/" + Get.get_host(dic['url']) + "_dnslog.html文件中")
        
        # 本地模式关闭服务器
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
        '''
        根据请求包进行检测
        '''
        # 检测文件是否已存在
        if os.path.exists(self.dic_origin['request']) == False:
            print("[!]: 文件" + self.dic_origin['request'] + "不存在")
            return
        # 读取请求信息
        self.dic_origin = Fread.fread_request(self.dic_origin)
        # print(dic_origin)
        self._check()

    def _check_multiple(self, target):
        '''
        检测多个目标URL
        :param target: list()
        :return:
        '''
        # print(target)

        for url in target:
            if url != "":  # 不为空值时
                # url设置
                self.dic_origin['url'] = url
                self._check()
