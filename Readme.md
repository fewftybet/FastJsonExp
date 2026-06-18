## 简介

![](https://socialify.git.ci/smallfox233/JsonExp/image?font=Inter&forks=1&language=1&name=1&owner=1&pattern=Brick%20Wall&stargazers=1&theme=Auto)

**作者：** Diger_Young

**项目：** https://github.com/smallfox233/JsonExp

**版本：** 1.4.1

```
1. 根据现有payload，检测目标是否存在fastjson或jackson漏洞（工具仅用于检测漏洞、定位payload）
2. 若存在漏洞，可根据对应payload进行后渗透利用
3. 若出现新的漏洞时，可将最新的payload新增至txt中（需修改格式）
4. 工具无法完全替代手工检测，仅作为辅助工具使用

现在能遇见的fastjson漏洞不是很多了，决定在JsonExp 1.4.1版本开放源码
后续可以使用python直接调用脚本去检测，有问题可以自行修改调试代码提交issue
```

## 使用

```
安装第三方库
pip3 install -r requirement.txt -i https://pypi.tuna.tsinghua.edu.cn/simple

检测单个站点:
python3 JsonExp.py -u [目标] -l [LDAP服务地址]

根据请求包检测单个站点：
python3 JsonExp.py -req [目标.txt] -l [LDAP服务地址]

根据文本检测多个站点:
python3 JsonExp.py -uf [目标.txt] -l [LDAP服务地址]
```



| 参数    | 别名       | 作用                                     | 例子                                |
| ------- | ---------- |----------------------------------------| ----------------------------------- |
| -u      | --url      | 指定目标url                                | -u http://www.test.com              |
| -uf     | --urlfile  | 指定目标url文档，每行一个url                      | -uf url.txt                         |
| -req    | --request  | 指定请求包                                  | -req request.txt                    |
| -to     | --timeout  | 指定请求超时时长，默认为10秒                        | -to 8                               |
| -f      | --file     | 指定payload文本路径，默认为template/fastjson.txt | -f payload.txt                      |
| -t      | --type     | 指定HTTP请求类型，默认为post                     | -t get                              |
| -l      | --ldap     | 指定ldap地址                               | -l xxx.xxx.xxx:8080                 |
| -r      | --rmi      | 指定rmi地址                                | -r xxx.xxx.xxx:8080                 |
| -c      | --cookie   | 指定cookie值                              | --cookie "name=xxx;sessionid=xxxxx" |
| -pro    | --protocol | 指定请求包所使用的协议，需结合-req参数使用，默认为http协议      | -req request.txt -pro https         |
| -proxy  | --proxy    | 设置代理                                   | --proxy http://127.0.0.1:8080       |
| -dnslog | --dnslog   | 是否申请dnslog进行检测，默认为false（此功能需挂全局代理）     | --dnslog true                       |
| -local  | --local    | 本地模式/内网模式检测，在本地启动HTTP服务接收请求              | --local true                        |
| -port   | --port     | 本地HTTP服务端口号，默认为8080                         | -port 9090                          |
| -p      | --param    | 指定要替换的URL参数名，将payload注入到指定参数中             | -p auth                             |







### DNSlog检测

#### 自定义地址

![](img/1.png)

若出现dnslog回弹，可根据前面的编号去寻找对应的payload

自**1.4.0版本**起，编号由7-9位的**随机数字+字母**组成

```
编号.地址
```



![](img/2.png)

![](img/3.png)

#### 随机地址

自**1.4.1版本**新增功能，参考自[pocsuite3](https://github.com/knownsec/pocsuite3)

需挂**全局代理**才能访问并申请资源，**使用此功能将对发包速度产生较大影响。**

![](img/13.png)

若存在dnslog回弹结果，将会生成`/result/xxx_dnslog.html`文件，没触发dnslog则不会生成该文件。

![](img/14.png)

![](img/15.png)

#### 本地模式/内网模式

自**1.4.1版本**新增功能，适用于**内网环境**下无法使用外部DNSLog服务的情况。

在本地启动HTTP服务，目标服务器访问payload中的地址时会在本地记录请求信息。

```shell
# 使用本地模式检测
python3 JsonExp.py -u http://目标地址 --local true

# 指定本地服务端口
python3 JsonExp.py -u http://目标地址 --local true -port 9090

# 结合请求包使用
python3 JsonExp.py -req request.txt --local true -port 8888
```

**使用流程：**

1. 使用`--local`参数启动工具，工具会在本地启动HTTP服务
2. 工具会自动获取本机IP地址并在payload中使用
3. 目标服务器访问payload中的地址时，本地服务会记录请求信息
4. 检测结束后，结果保存在DNSLog回显结果文件中

**注意事项：**

```
1. 本地模式适用于内网环境，目标需能访问到攻击者机器
2. 若目标在云环境，需在云服务器上启动本地服务
3. 本地模式仅记录HTTP/DNS请求，无法替代完整的DNSLog服务
4. 使用-dnslog功能时需挂全局代理，--local不需要
```

### 多参数URL注入

当目标URL存在多个参数或需要在Cookie/Header中注入时，可使用`-p`参数指定注入位置。

```shell
# 注入到URL参数中（替换auth参数的值，保留action=login不变）
python3 JsonExp.py -u 'http://127.0.0.1:8787/fastjson/json-in-query?auth={"user":"admin"}&action=login' --local true -p auth

# 注入到Cookie请求头中
python3 JsonExp.py -u http://127.0.0.1:8787/api --local true -p Cookie

# 注入到任意请求头中（如Authorization）
python3 JsonExp.py -u http://127.0.0.1:8787/api --local true -p Header:Authorization

# 结合请求包使用
python3 JsonExp.py -req request.txt --local true -p auth
```

**效果说明：**

| 用法 | 注入位置 | 说明 |
|------|----------|------|
| `-p auth` | URL参数 | 替换URL中`auth`参数的值为payload |
| `-p Cookie` | Cookie请求头 | 将payload放入Cookie头中发送 |
| `-p Header:XXX` | 自定义请求头 | 将payload放入指定请求头中发送 |
| 不使用 `-p` | POST Body | 默认模式，将payload发送到POST请求体 |

### LDAP检测

若为**内网环境**/**目标无法DNS解析**时，可使用工具在**本地/云服务器**起一个LDAP服务

https://github.com/WhiteHSBG/JNDIExploit

![](img/4.png)

将**域名**换成**IP:端口**即可（上图中使用的是8090作为LDAP服务端口）

![](img/5.png)

此时LDAP服务器可收到**路径**信息，可根据路径信息来定位触发漏洞的payload

![](img/6.png)

### 请求包检测

若使用`-req`参数进行检测时，需要设置需要检测的变量值位置

将请求中需要检测的位置替换为`$payload$`，其余位置不变，保存为req.txt（文件名任意）

**格式：**

```json
POST /xxx HTTP/1.1
Host: xxx

$payload$
```

然后通过`-req`指定该文件，根据请求包进行漏洞检测

```
JsonExp -req req.txt -l xxx.xxx.xxx
```

**示例：**

![](img/8.png)

![](img/9.png)

![](img/10.png)

**注意：**

```
1. $payload$必须英文小写
2. 若$payload$指定多个位置时仍可检测漏洞，但无法定位具体的漏洞参数
3. 若$payload$设置在请求头中，将无法检测
4. 一个文件仅限一个请求包，出现多个请求包时将会出错
5. 发送时默认采用http协议，若请求包为https协议，需使用-pro https来指定协议类型
```



### Payload介绍

默认的payload保存在template文件夹下

**格式：** `{.........$type$://$ip$/路径....}#注释内容`

```
$type$	用于指定ldap或rmi服务类型（必须小写）
$ip$	用于指定ldap地址或rmi地址（必须小写）
路径	若LDAP服务器地址为IP时，需要通过不同的路径来定位触发漏洞的payload
```

**注意：**

```
1. 每行分为两个部分，一个是漏洞利用的payload，另一个部分是注释
2. payload必须写在注释的前面
3. 注释符#及其之后的内容，将会在检测时被忽略
4. 若payload为多行，则需将其中的换行符删去，保证一个payload占据一行
5. $type$和$ip$必须英文小写
```

### 结果展示功能

输出结果参考自`xray`，模板路径为`template/report.html`，请勿删除该文件

执行程序后，将会在`result`目录下生成`域名.html`或`ip.html`文件

![](img/7.png)

### 代理设置

使用`--proxy`设置代理，可用于调试信息、绕waf等操作

```shell
--proxy http://127.0.0.1:8080
```

burpsuite中设置代理

![](img/11.png)

将工具的流量代理到burpsuite中（此工具不能适应所有的情况，可通过该方式对payload进行适当调整）

![](img/12.png)
