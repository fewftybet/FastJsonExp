# 作者：小狐狸FM
# 版本：2024.07.12

import json, re, sys, random, os
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import lib.get as Get


def is_ip(txt):
    '''
    检测字符串是否含有ip地址
    :param txt:
    :return: bool
    '''
    # 数据处理
    txt = txt.split(":")[0]  # 截取ip地址，删除端口信息
    # 正则匹配
    pattern = "^((2(5[0-5]|[0-4]\d))|[0-1]?\d{1,2})(\.((2(5[0-5]|[0-4]\d))|[0-1]?\d{1,2})){3}$"
    if re.match(pattern=pattern, string=txt) == None:
        return False
    return True


def format_path(path):
    '''
    处理路径信息
    :param path:
    :return: str
    '''
    if "//" in path:
        path = path.replace("//", "/")
        path = path.replace(" ", "")
    return path


def format_req(dic):
    '''
    将请求包信息格式化输出
    :param dic: 基础数据 dict
    :return: str
    '''
    # 定义
    result = ""
    payload = ""
    path = ""
    url = ""
    # 初始化
    result = dic['type'].upper()
    if dic['type'].lower() == "get":  # GET类型
        payload = dic['payload']
        path = dic['path']
        result += " " + path + "?" + payload + " HTTP/1.1\r\n"  # 请求路径
    elif dic['type'].lower() == "post":  # POST类型
        payload = dic['body']
        path = dic['path'].replace("$payload$", dic['payload'])
        result += " " + path + " HTTP/1.1\r\n"  # 请求路径
    # Host值
    if Get.get_port(dic['url']) != "":  # Host中存在端口时
        result += "Host: " + Get.get_host(dic['url']) + ":" + Get.get_port(dic['url']) + r"\r\n"
    else:
        result += "Host: " + Get.get_host(dic['url']) + r"\r\n"
    # 请求头信息
    for key, value in dic['header'].items():
        result += key + ": "
        result += value + r"\r\n"
    # 请求payload
    if dic['type'].lower() == "post":
        result += r"\r\n"
        result += dic['payload']

    return result


def format_res(response):
    '''
    将返回包结果格式化输出
    :param response:
    :return: str
    '''
    # 头部信息
    result = "HTTP/1.1 " + str(response.status_code) + r"\r\n"
    # 返回报头信息
    for key, value in response.headers.items():
        result += key + ": "
        result += value + r"\r\n"
    # 返回报文内容body
    result += r"\r\n"
    try:
        result += str(json.loads(response.text))  # 针对返回内容为json数据进行修改
    except:  # 若json转换出错时，即返回内容不为json数据
        text = response.text
        text = text.replace("'", "\'")
        text = text.replace('"', '\"')
        result += text
    # 特殊情况处理
    if '<div class=\"title\"><h1>Burp Suite Professional</h1></div>' in result:  # 存在抓包代理返回报错时
        result = "Burp Suite抓包报错，无法访问目标站点"
    return result


def format_payload(dic, now):
    '''
    1. 替换payload中的$type$、$ip$信息
    2. 将payload写入请求内容中
    支持 -p 参数指定注入位置：
      -p auth   → 注入到URL的auth参数
      -p Cookie → 注入到Cookie请求头
      -p Header:XXX → 注入到任意请求头
    :param dic:
    :param now: 当前的编号
    :return: body,header,body,url
    '''
    header = dic['header']  # 请求头
    body = ""  # post请求体
    url = ""  # 目标url
    ldap_rmi = ""  # ldap或rmi地址

    # 数据处理
    url = dic['url'].replace(" ", "")
    if 'rmi' in ldap_rmi:
        ldap_rmi = dic['rmi']
    elif dic['ldap_rmi'] != "":
        ldap_rmi = dic['ldap_rmi']
    elif 'ldap' in dic:
        ldap_rmi = dic["ldap"]
    elif 'custom_dnslog' in dic:
        ldap_rmi = dic["custom_dnslog"]
    else:
        ldap_rmi = ""

    # 获取注入模式
    param_name = dic.get('param_name', '')

    # 判断注入类型：Header/Cookie/URL参数/默认Body
    inject_type = 'body'  # 默认注入到POST body
    header_key = ''  # 请求头键名

    if param_name:
        # 检查是否为请求头注入（Cookie 或 Header:XXX）
        if param_name.lower() == 'cookie':
            inject_type = 'cookie'
            header_key = 'Cookie'
        elif param_name.lower().startswith('header:'):
            inject_type = 'header'
            header_key = param_name.split(':', 1)[1].strip()
        else:
            inject_type = 'url_param'
            header_key = param_name

    # 根据注入类型处理
    if inject_type == 'url_param':
        # URL参数注入：替换指定URL参数的值
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        if header_key in params:
            # 找到指定参数，将其值替换为原始payload（含变量）
            params[header_key] = [dic['payload']]
            new_query = urlencode(params, doseq=True)
            url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
            # 再对URL进行变量替换
            url = url.replace("$ip$", now + ldap_rmi)
            if 'custom_dnslog' in dic:
                url = url.replace("$dnslog$", now + "." + dic["custom_dnslog"])
            elif 'ldap' in dic and dic.get('dnslog') or dic.get('local'):
                url = url.replace("$dnslog$", now + "." + dic["ldap"])
            else:
                url = url.replace("$dnslog$", now + ".dnslog.example.com")
            if "rmi" in dic:
                url = url.replace("$type$", "rmi")
            else:
                url = url.replace("$type$", "ldap")
            body = ""
        else:
            print(f"[!] 警告：URL中未找到参数 '{header_key}'，将使用默认Body模式")
            inject_type = 'body'

    if inject_type == 'cookie':
        # Cookie注入
        cookie_val = dic['payload']
        cookie_val = cookie_val.replace("$ip$", now + ldap_rmi)
        if 'custom_dnslog' in dic:
            cookie_val = cookie_val.replace("$dnslog$", now + "." + dic["custom_dnslog"])
        elif 'ldap' in dic and dic.get('dnslog') or dic.get('local'):
            cookie_val = cookie_val.replace("$dnslog$", now + "." + dic["ldap"])
        else:
            cookie_val = cookie_val.replace("$dnslog$", now + ".dnslog.example.com")
        if "rmi" in dic:
            cookie_val = cookie_val.replace("$type$", "rmi")
        else:
            cookie_val = cookie_val.replace("$type$", "ldap")
        header['Cookie'] = cookie_val
        body = ""
        # URL清除payload占位符
        url = url.replace("$payload$", "")
        url = url.replace("$ip$", "")
        url = url.replace("$dnslog$", "")
        url = url.replace("$type$", "")

    if inject_type == 'header':
        # 自定义请求头注入
        hval = dic['payload']
        hval = hval.replace("$ip$", now + ldap_rmi)
        if 'custom_dnslog' in dic:
            hval = hval.replace("$dnslog$", now + "." + dic["custom_dnslog"])
        elif 'ldap' in dic and dic.get('dnslog') or dic.get('local'):
            hval = hval.replace("$dnslog$", now + "." + dic["ldap"])
        else:
            hval = hval.replace("$dnslog$", now + ".dnslog.example.com")
        if "rmi" in dic:
            hval = hval.replace("$type$", "rmi")
        else:
            hval = hval.replace("$type$", "ldap")
        header[header_key] = hval
        body = ""
        # URL清除payload占位符
        url = url.replace("$payload$", "")
        url = url.replace("$ip$", "")
        url = url.replace("$dnslog$", "")
        url = url.replace("$type$", "")

    if inject_type == 'body':
        # 默认模式：POST body注入
        body = dic['body'].replace("$payload$", dic['payload'])
        body = body.replace("$ip$", now + ldap_rmi)
        if 'custom_dnslog' in dic:
            body = body.replace("$dnslog$", now + "." + dic["custom_dnslog"])
        elif 'ldap' in dic and dic.get('dnslog') or dic.get('local'):
            body = body.replace("$dnslog$", now + "." + dic["ldap"])
        else:
            body = body.replace("$dnslog$", now + ".dnslog.example.com")
        if "rmi" in dic:
            body = body.replace("$type$", "rmi")
        else:
            body = body.replace("$type$", "ldap")
        # URL替换
        url = url.replace("$payload$", dic['payload'])
        url = url.replace("$ip$", now + ldap_rmi)
        if 'custom_dnslog' in dic:
            url = url.replace("$dnslog$", now + "." + dic["custom_dnslog"])
        elif 'ldap' in dic and dic.get('dnslog') or dic.get('local'):
            url = url.replace("$dnslog$", now + "." + dic["ldap"])
        else:
            url = url.replace("$dnslog$", now + ".dnslog.example.com")
        if "rmi" in dic:
            url = url.replace("$type$", "rmi")
        else:
            url = url.replace("$type$", "ldap")

    return body, header, body, url


def format_result(create_time, url, payload, req, http_type, ldap_rmi, res, similarity=-1):
    '''
    :param create_time: 发包时间,int
    :param url: 目标URL,str
    :param payload: 攻击载荷,str
    :param req: 请求报文,str
    :param res: 返回包,str
    :param http_type: 请求类型,str
    :param ldap_rmi: LDAP或RMI地址
    :param similarity: 相似度,-1表示未计算
    :return: str
    '''
    result = ""
    # 转义处理 - 先处理反斜杠避免双重转义
    # 将 \r\n 替换为 \\r\\n（在JSON中显示为 \r\n）
    # 注意：先不要转义 " ，后面统一处理
    url = url.replace('\\', '\\\\')
    payload = payload.replace('\\', '\\\\')
    req = req.replace('\\', '\\\\')
    res = res.replace('\\', '\\\\')
    # 转义双引号
    url = url.replace('"', '\\"')
    payload = payload.replace('"', '\\"')
    req = req.replace('"', '\\"')
    res = res.replace('"', '\\"')
    # 转义换行符和制表符避免破坏JS
    url = url.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
    payload = payload.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
    req = req.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
    res = res.replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')
    # 转义可能导致JS注入的字符
    payload = payload.replace('</', '<\\/')
    req = req.replace('</', '<\\/')
    res = res.replace('</', '<\\/')
    # 发包时间
    result = r'''<script class='web-vulns'>webVulns.push({"create_time":''' + str(create_time)
    # 目标url
    result += r''',"detail":{"addr":"''' + url
    # fastjson/jackson payload
    result += r'''","payload":"''' + payload
    # 请求包
    result += r'''","snapshot":[["''' + req
    # 返回包
    result += r'''","''' + res
    # 请求类型
    result += r'''"]],"extra":{"param":{"key":"''' + str(http_type).upper()
    # ldap地址
    result += r'''","ldap":"''' + ldap_rmi
    result += r'''","value":""}}},"ldap":"''' + ldap_rmi
    # 目标url
    result += r'''","target":{"url":"''' + url
    # ldap地址
    result += r'''","params":[{"ldap":"''' + ldap_rmi
    # 请求类型
    result += r'''","path":["''' + str(http_type).upper() + r'''"]}]}})</script>'''
    return result

def format_similarity_js(similarity_results):
    '''
    生成相似度JS脚本，用于在HTML报告中添加相似度列并支持点击排序
    :param similarity_results: [{'index': int, 'similarity': float, 'status_code': int, 'resp_size': int, 'payload': str}]
    :return: str JS脚本内容
    '''
    # 构建相似度映射字典 {index: similarity}
    sim_map = {}
    for sr in similarity_results:
        sim_map[sr['index']] = sr['similarity']

    result = '<script>\n'
    result += 'window.similarityMap = ' + json.dumps(sim_map) + ';\n'
    result += '''
document.addEventListener('DOMContentLoaded', function() {
    // 等待DOM渲染完成
    setTimeout(function() {
        var table = document.querySelector('table');
        if (!table) return;
        
        var thead = table.querySelector('thead');
        var tbody = table.querySelector('tbody');
        if (!thead || !tbody) return;
        
        var headerRow = thead.querySelector('tr');
        if (!headerRow) return;
        
        // 添加相似度列头
        var thSim = document.createElement('th');
        thSim.innerHTML = '相似度 <span class="sort-indicator">&#x25B2;&#x25BC;</span>';
        thSim.style.cssText = 'cursor:pointer;user-select:none;padding:8px 12px;white-space:nowrap;';
        thSim.title = '点击排序';
        headerRow.insertBefore(thSim, headerRow.querySelector('th:last-child'));
        
        // 排序状态
        var sortAsc = true;
        var sortActive = false;
        
        thSim.addEventListener('click', function() {
            var rows = Array.from(tbody.querySelectorAll('tr'));
            rows.forEach(function(row) {
                var idx = row.getAttribute('data-idx');
                row.dataset.sim = window.similarityMap[idx] || -1;
            });
            
            rows.sort(function(a, b) {
                var sa = parseFloat(a.dataset.sim) || 0;
                var sb = parseFloat(b.dataset.sim) || 0;
                return sortAsc ? sa - sb : sb - sa;
            });
            
            sortAsc = !sortAsc;
            sortActive = true;
            
            // 重新插入行
            rows.forEach(function(row) { tbody.appendChild(row); });
            
            // 更新指示器
            thSim.querySelector('.sort-indicator').textContent = sortAsc ? '\u25B2\u25BC' : (sortAsc ? '\u25B2' : '\u25BC');
        });
        
        // 为每一行添加data-idx属性和相似度单元格
        var allScriptTags = document.querySelectorAll('script.web-vulns');
        var rows = tbody.querySelectorAll('tr');
        rows.forEach(function(row, idx) {
            // 尝试从行中提取序号
            var tds = row.querySelectorAll('td');
            if (tds.length > 0) {
                var firstTd = tds[0];
                var idxStr = firstTd.textContent.trim();
                // 添加相似度数据属性
                var sim = window.similarityMap[idxStr];
                if (sim !== undefined) {
                    row.setAttribute('data-idx', idxStr);
                    
                    // 添加相似度单元格
                    var tdSim = document.createElement('td');
                    tdSim.className = 'similarity-cell';
                    var simPct = sim.toFixed(1) + '%';
                    tdSim.textContent = simPct;
                    tdSim.style.cssText = 'padding:8px 12px;font-weight:bold;text-align:center;';
                    
                    if (sim < 50) {
                        tdSim.style.color = '#c62828';
                        tdSim.style.backgroundColor = '#ffebee';
                    } else if (sim < 80) {
                        tdSim.style.color = '#ef6c00';
                        tdSim.style.backgroundColor = '#fff3e0';
                    } else if (sim < 95) {
                        tdSim.style.color = '#f57f17';
                        tdSim.style.backgroundColor = '#fffde7';
                    } else {
                        tdSim.style.color = '#2e7d32';
                        tdSim.style.backgroundColor = '#e8f5e9';
                    }
                    
                    // 插入到最后一列之前
                    headerRow.insertBefore(thSim, headerRow.querySelector('th:last-child'));
                    row.insertBefore(tdSim, row.querySelector('td:last-child'));
                }
            }
        });
    }, 1000);
});
</script>\n'''
    return result


def format_result_dnslog(data):
    '''
    :data: [{"dnslog":"xxx","ip":"xxx","time":"xxx"},xxx]
    :return: <tr><td>233.2357o713p27f4mxjk0k07js744929818d.oaste.me</td><td>46.232.120.227</td><td>2020-12-01 11:21:57.33</td></tr>
    '''
    # 定义
    result = ""
    # 读取信息
    for sub_dnslog in data:
        # 域名
        result += "<tr><td>" + sub_dnslog['dnslog'] + "</td>"
        # IP
        result += "<td>" + sub_dnslog['ip'] + "</td>"
        # 发包时间
        result += "<td>" + sub_dnslog['time'] + "</td>"
    return result

def format_local_dnslog(data):
    '''
    处理本地DNSLog数据
    :data: [{'protocol': 'http', 'remote-address': 'IP', 'path': '/path', 'timestamp': '时间', 'method': 'GET', 'headers': {}}, ...]
    :return: [{"dnslog":"xxx","ip":"xxx","time":"xxx"},xxx]
    '''
    result = []
    for req in data:
        tmp = dict()
        tmp['ip'] = req.get('remote-address', '')
        tmp['time'] = req.get('timestamp', '')
        tmp['dnslog'] = req.get('path', '')
        result.append(tmp)
    return result


def output_dnslog(in_path="template/dnslog.html", filename="", result_data=""):
    '''
        输出检测结果,保存至result文件夹
        :param in_path: 模板路径 str
        :param filename: 结果文件名 str
        :param result_data: 结果 str
        :return: bool
        '''
    tmp = ""
    # 检测文件名是否包含.html后缀
    if ".html" not in filename:  # 不含.html时
        filename += ".html"  # 追加后缀
    # 检测文件夹是否存在
    if os.path.exists("result") == False:  # 不存在时
        os.mkdir("result")  # 创建文件夹
    # 检测模板是否存在
    if os.path.exists(in_path) == False:  # 不存在时
        print("[!] 模板" + in_path + "识别失败")  # 报错消息
        sys.exit()
    else:  # 已存在时
        with open(in_path, "r", encoding="utf-8") as fp:  # 读取模板数据
            tmp = fp.read()
    # 检测结果是否已存在
    if os.path.exists("result/" + filename) == True:  # 已存在时
        data = result_data  # 新增数据
        # 读取原有数据
        with open("result/" + filename, "r", encoding="utf-8") as fp:  # 读取
            tmp = fp.read()
        # 写入新数据
        data = tmp.replace("<!--Data-->", result_data + "<!--Data-->")  # 模板数据 + 新增数据
        with open("result/" + filename, "w", encoding="utf-8") as fp:  # 追加
            fp.write(data)
    else:  # 不存在时
        data = tmp.replace("<!--Data-->", result_data + "<!--Data-->")  # 模板数据 + 新增数据
        with open("result/" + filename, "w", encoding="utf-8") as fp:  # 新建
            fp.write(data)


def output(in_path="template/report.html", filename="", result_data=""):
    '''
    输出检测结果,保存至result文件夹
    :param in_path: 模板路径 str
    :param filename: 结果文件名 str
    :param result_data: 结果 str
    :return: bool
    '''
    tmp = ""
    # 检测文件名是否包含.html后缀
    if ".html" not in filename:  # 不含.html时
        filename += ".html"  # 追加后缀
    # 检测文件夹是否存在
    if os.path.exists("result") == False:  # 不存在时
        os.mkdir("result")  # 创建文件夹
    # 检测模板是否存在
    if os.path.exists(in_path) == False:  # 不存在时
        print("[!] 模板" + in_path + "识别失败")  # 报错消息
        sys.exit()
    else:  # 已存在时
        with open(in_path, "r", encoding="utf-8") as fp:  # 读取模板数据
            tmp = fp.read()
    # 检测结果是否已存在
    if os.path.exists("result/" + filename) == True:  # 已存在时
        data = result_data  # 新增数据
        with open("result/" + filename, "a+", encoding="utf-8") as fp:  # 追加
            fp.write(data)
    else:  # 不存在时
        data = tmp + result_data  # 模板数据 + 新增数据
        with open("result/" + filename, "w", encoding="utf-8") as fp:  # 新建
            fp.write(data)


def output_similarity_js(filename="", similarity_js=""):
    '''
    输出相似度JS脚本到HTML报告中
    :param filename: 结果文件名 str
    :param similarity_js: 相似度JS脚本 str
    :return: bool
    '''
    # 检测文件名是否包含.html后缀
    if ".html" not in filename:  # 不含.html时
        filename += ".html"  # 追加后缀
    # 检测文件夹是否存在
    if os.path.exists("result") == False:  # 不存在时
        os.mkdir("result")  # 创建文件夹
    # 检测结果是否已存在
    result_file = "result/" + filename
    if os.path.exists(result_file) == True:  # 已存在时
        with open(result_file, "r", encoding="utf-8") as fp:  # 读取
            tmp = fp.read()
        # 将相似度JS插入到</body>标签之前
        tmp = tmp.replace("</body>", similarity_js + "</body>")
        with open(result_file, "w", encoding="utf-8") as fp:  # 写入
            fp.write(tmp)


if __name__ == '__main__':
    print(format_result_dnslog([{'ip': '46.232.120.227', 'time': '2023-08-18 10:13:38',
                                 'dnslog': '123.2357o713p27f4mxjk0k07js744929818d.oast.me'},
                                {'ip': '46.232.120.227', 'time': '2023-08-18 10:13:38',
                                 'dnslog': '233.2357o713p27f4mxjk0k07js744929818d.oast.me'}]))
