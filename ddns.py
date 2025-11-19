import requests
import os
import time
from datetime import datetime
import logging
import datetime
import hashlib
import hmac
import json
from urllib.parse import quote
from collections import OrderedDict


Service = "DNS"
Version = "2018-08-01"
Region = "cn-north-1"
Host = "dns.volcengineapi.com"

# 配置日志（输出到控制台+文件，方便排查）
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),  # 控制台输出（极空间容器日志可看）
        logging.FileHandler('/app/ddns.log', encoding='utf-8')  # 文件日志（挂载后可本地查看）
    ]
)

# 读取环境变量（后续在Docker中配置，无需修改脚本）
ACCESS_KEY = os.getenv("VOLC_ACCESS_KEY")
SECRET_KEY = os.getenv("VOLC_SECRET_KEY")
DOMAIN = os.getenv("VOLC_DOMAIN")  
RECORD_ID = os.getenv("VOLC_RECORD_ID")  # A记录ID（纯数字）
CHECK_INTERVAL = int(os.getenv("CHECK_INTERVAL", 300))  # 检测间隔（秒）
IP_API_LIST = [  # 多IP接口冗余，一个失败自动用下一个
    "https://api.ip.sb/ip",
    "https://ifconfig.me/ip",
    "https://ipinfo.io/ip",
    "https://api.ipify.org"
]

def get_public_ip():
    """多接口获取公网IP，确保准确性"""
    for api in IP_API_LIST:
        try:
            response = requests.get(api, timeout=10, verify=False)  # 忽略SSL警告（避免部分接口报错）
            response.raise_for_status()
            ip = response.text.strip()
            logging.info(f"通过接口 {api} 获取公网IP：{ip}")
            return ip
        except Exception as e:
            logging.warning(f"接口 {api} 获取IP失败：{str(e)}，尝试下一个接口")
    logging.error("所有IP接口均失败，无法获取公网IP")
    return None


def norm_query(params):
    query = ""
    for key in sorted(params.keys()):
        if type(params[key]) == list:
            for k in params[key]:
                query = (
                        query + quote(key, safe="-_.~") + "=" + quote(k, safe="-_.~") + "&"
                )
        else:
            query = (query + quote(key, safe="-_.~") + "=" + quote(params[key], safe="-_.~") + "&")
    query = query[:-1]
    return query.replace("+", "%20")


# 第一步：准备辅助函数。
# sha256 非对称加密
def hmac_sha256(key: bytes, content: str):
    return hmac.new(key, content.encode("utf-8"), hashlib.sha256).digest()


# sha256 hash算法
def hash_sha256(content: str):
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


# 第二步：创建一个 API 请求函数。签名计算的过程包含在该函数中。
def request(method, query, header, ak, sk, action, body):
    # 第三步：创建身份证明。其中的 Service 和 Region 字段是固定的。ak 和 sk 分别代表
    # AccessKeyID 和 SecretAccessKey。同时需要初始化签名结构体。一些签名计算时需要的属性也在这里处理。
    # 初始化身份证明结构体
    credential = {
        "access_key_id": ak,
        "secret_access_key": sk,
        "service": Service,
        "region": Region,
    }
    # 初始化签名结构体
    query = {"Action": action, "Version": Version, **query}
    sorted_query = OrderedDict(sorted(query.items()))

    request_param = {
        "body":"",
        "host": Host,
        "path": "/",
        "method": method,
        "content_type": "application/json",
        "date": datetime.datetime.utcnow(),
        "query": sorted_query,
    }

    if method == "POST":
        request_param["body"] = json.dumps(body)

    # 第四步：接下来开始计算签名。在计算签名前，先准备好用于接收签算结果的 signResult 变量，并设置一些参数。
    # 初始化签名结果的结构体
    x_date = request_param["date"].strftime("%Y%m%dT%H%M%SZ")
    short_x_date = x_date[:8]
    x_content_sha256 = hash_sha256(request_param["body"])
    sign_result = {
        "Host": request_param["host"],
        "X-Content-Sha256": x_content_sha256,
        "X-Date": x_date,
        "Content-Type": request_param["content_type"],
    }
    # 第五步：计算 Signature 签名。
    signed_headers_str = ";".join(
        ["content-type", "host", "x-content-sha256", "x-date"]
    )
    canonical_request_str = "\n".join(
        [request_param["method"],
         request_param["path"],
         norm_query(request_param["query"]),
         "\n".join(
             [
                 "content-type:" + request_param["content_type"],
                 "host:" + request_param["host"],
                 "x-content-sha256:" + x_content_sha256,
                 "x-date:" + x_date,
             ]
         ),
         "",
         signed_headers_str,
         x_content_sha256,
         ]
    )
    hashed_canonical_request = hash_sha256(canonical_request_str)
    credential_scope = "/".join([short_x_date, credential["region"], credential["service"], "request"])
    string_to_sign = "\n".join(["HMAC-SHA256", x_date, credential_scope, hashed_canonical_request])
    k_date = hmac_sha256(credential["secret_access_key"].encode("utf-8"), short_x_date)
    k_region = hmac_sha256(k_date, credential["region"])
    k_service = hmac_sha256(k_region, credential["service"])
    k_signing = hmac_sha256(k_service, "request")
    signature = hmac_sha256(k_signing, string_to_sign).hex()
    sign_result["Authorization"] = "HMAC-SHA256 Credential={}, SignedHeaders={}, Signature={}".format(
        credential["access_key_id"] + "/" + credential_scope,
        signed_headers_str,
        signature,
    )
    header = {**header, **sign_result}
    # 第六步：将 Signature 签名写入 HTTP Header 中，并发送 HTTP 请求。
    if method == "POST":
        r = requests.post("https://{}{}".format(request_param["host"], request_param["path"]),
                          headers=header,
                          params=request_param["query"],
                          data=request_param["body"],
                          )
        return r.json()
    if method == "GET":
        r = requests.get("https://{}{}".format(request_param["host"], request_param["path"]),
                          headers=header,
                          params=request_param["query"],
                          data=request_param["body"],
                          )
        return r.json()


def updateRecord(current_ip,host,record_id): 
    # （POST 请求）调用 UpdateRecord API
    request_body = {
        "ProjectName":"default",
        "Value":current_ip,
        "TTL":600,
        "Weight":1,
        "RecordID":record_id,
        "Host":host,
        "Line":"default"
        }
    result = request("POST", {}, {}, ACCESS_KEY, SECRET_KEY, "UpdateRecord", request_body)
    print(result)

def main():
    """主逻辑：循环检测IP变更并更新"""
# 初始化检查（必选参数是否齐全）
    required_env = ["VOLC_ACCESS_KEY", "VOLC_SECRET_KEY", "VOLC_DOMAIN", "VOLC_RECORD_ID"]
    missing_env = [env for env in required_env if not os.getenv(env)]
    if missing_env:
        logging.critical(f"缺少必要环境变量：{','.join(missing_env)}，程序退出")
        exit(1)
        
    logging.info("="*50)
    logging.info("火山引擎DDNS服务启动成功！")
    logging.info(f"配置信息：域名={DOMAIN}，记录ID={RECORD_ID}，检测间隔={CHECK_INTERVAL}秒")
    logging.info("="*50)

    last_ip = None  # 记录上一次IP（避免重复更新）
    while True:
        try:
            current_ip = get_public_ip()
            if not current_ip:
                logging.warning("未获取到有效公网IP，等待60秒后重试")
                time.sleep(60)
                continue

            # IP未变更 → 跳过
            if current_ip == last_ip:
                logging.info(f"公网IP未变更：{current_ip}，继续等待")
                time.sleep(CHECK_INTERVAL)
                continue

            # IP变更 → 执行更新
            logging.info(f"公网IP已变更：{last_ip} → {current_ip}，开始更新DNS")
            update_success = updateRecord(current_ip,DOMAIN,RECORD_ID)
            if update_success:
                last_ip = current_ip  # 更新成功后，记录新IP

        except Exception as e:
            logging.error(f"主循环异常：{str(e)}，10秒后恢复运行")
            time.sleep(10)
        finally:
            time.sleep(CHECK_INTERVAL)

if __name__ == "__main__":
    main()

    