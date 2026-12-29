# -*- coding: utf-8 -*-
"""refresh_linux.py - 云端(Linux)节点刷新: 拉订阅 -> 测速 -> 生成分流配置

由 GitHub Actions 定时执行(见 .github/workflows/refresh.yml):
  1. 拉取两份订阅(ermao / proxypool), 失败时用仓库内 cache/ 缓存
  2. TCP 初筛 -> 起 sing-box 实测 github/google/youtube 三站 + 1MB 下载测速
  3. 写 proxy/config1-6.json(纯节点) 和 proxy/ag.json(国内直连分流)
  4. 同步 out/ag.json + out/meta.json 供本机用 jsDelivr 拉取
"""
import base64
import concurrent.futures as cf
import glob
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
PROXY_DIR = os.path.join(BASE, "proxy")
OUT_DIR = os.path.join(BASE, "out")
CACHE_DIR = os.path.join(BASE, "cache")
for d in (PROXY_DIR, OUT_DIR, CACHE_DIR):
    os.makedirs(d, exist_ok=True)

SING = os.environ.get("SING_BOX") or shutil.which("sing-box") or "sing-box"
HTTP_PORT = 10808

SUBS = [
    ("ermao", "https://blog.ermao.net/sub/v2ray/ermao.net"),
    ("proxypool", "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt"),
]

SITES = [
    ("github.com", "/", (200, 301, 302)),
    ("www.google.com", "/generate_204", (204,)),
    ("www.youtube.com", "/", (200, 301, 302)),
]
SPEED_URL = "https://proof.ovh.net/files/1Mb.dat"
SPEED_BYTES = 1048576

CN_SUFFIXES = [
    "cn", "baidu.com", "bdstatic.com", "doubao.com", "feishu.cn", "feishu.net",
    "qq.com", "tencent.com", "weixin.qq.com", "aliyun.com", "aliyuncs.com",
    "taobao.com", "tmall.com", "jd.com", "bilibili.com", "zhihu.com",
    "workbuddy.ai", "workbuddy.cn", "tgalileo.com", "volces.com",
    "volcengine.com", "bytedance.com", "byteimg.com", "douyin.com",
    "getquark.com",
]


def log(msg):
    print(msg, flush=True)


# ---------- 1. 拉取与解析 ----------

def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")


def qs(u):
    return {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}


def parse(line):
    try:
        scheme = line.split("://", 1)[0].lower()
        if scheme == "vmess":
            j = json.loads(b64d(line[8:]))
            return dict(proto="vmess", name=j.get("ps", ""), host=j["add"], port=int(j["port"]),
                        uuid=j["id"], aid=int(j.get("aid", 0) or 0), scy=j.get("scy", "auto"),
                        tls=j.get("tls", ""), sni=j.get("sni", ""), net=j.get("net", "tcp"),
                        hdrt=j.get("host", ""), path=j.get("path", ""), fp=j.get("fp", ""),
                        alpn=j.get("alpn", ""))
        if scheme == "vless":
            u = urllib.parse.urlparse(line)
            q = qs(u)
            return dict(proto="vless", name=urllib.parse.unquote(u.fragment), host=u.hostname,
                        port=u.port, uuid=u.username, flow=q.get("flow", ""), tls=q.get("security", ""),
                        sni=q.get("sni", ""), net=q.get("type", "tcp"), hdrt=q.get("host", ""),
                        path=q.get("path", ""), fp=q.get("fp", ""), pbk=q.get("pbk", ""),
                        sid=q.get("sid", ""), alpn=q.get("alpn", ""))
        if scheme == "trojan":
            u = urllib.parse.urlparse(line)
            q = qs(u)
            return dict(proto="trojan", name=urllib.parse.unquote(u.fragment), host=u.hostname,
                        port=u.port, pwd=u.username, tls="tls", sni=q.get("sni", ""),
                        net=q.get("type", "tcp"), hdrt=q.get("host", ""), path=q.get("path", ""),
                        fp=q.get("fp", ""), alpn=q.get("alpn", ""))
        if scheme == "ss":
            body = line[5:]
            frag = ""
            if "#" in body:
                body, frag = body.split("#", 1)
            frag = urllib.parse.unquote(frag)
            if "@" in body:
                userinfo, hp = body.rsplit("@", 1)
                if ":" not in userinfo:
                    try:
                        userinfo = b64d(userinfo)
                    except Exception:
                        pass
                if ":" in userinfo:
                    method, pwd = userinfo.split(":", 1)
                else:
                    return None
                host, port = hp.rsplit(":", 1)
                return dict(proto="ss", name=frag, host=host, port=int(port), method=method, pwd=pwd)
            raise ValueError("ss format")
        if scheme in ("hysteria2", "hy2"):
            u = urllib.parse.urlparse(line)
            q = qs(u)
            return dict(proto="hysteria2", name=urllib.parse.unquote(u.fragment), host=u.hostname,
                        port=u.port, pwd=u.username, sni=q.get("sni", ""), insecure=True)
        if scheme == "tuic":
            u = urllib.parse.urlparse(line)
            q = qs(u)
            return dict(proto="tuic", name=urllib.parse.unquote(u.fragment), host=u.hostname,
                        port=u.port, uuid=u.username, pwd=u.password or "", sni=q.get("sni", ""),
                        alpn=q.get("alpn", ""))
        if scheme == "anytls":
            u = urllib.parse.urlparse(line)
            q = qs(u)
            return dict(proto="anytls", name=urllib.parse.unquote(u.fragment), host=u.hostname,
                        port=u.port, pwd=u.username, tls="tls", sni=q.get("sni", ""),
                        fp=q.get("fp", ""), alpn=q.get("alpn", ""))
    except Exception:
        return None
    return None


def fetch_one(name, url):
    req = urllib.request.Request(url, headers={"User-Agent": "v2rayN/7.25.6"})
    raw = urllib.request.build_opener().open(req, timeout=40).read().decode("utf-8", "ignore").strip()
    open(os.path.join(CACHE_DIR, name + ".txt"), "w", encoding="utf-8").write(raw)
    return raw


def fetch_all():
    lines = []
    for name, url in SUBS:
        raw = None
        for attempt in (1, 2):
            try:
                raw = fetch_one(name, url)
                log("  订阅 %s 拉取 OK" % name)
                break
            except Exception as e:
                if attempt == 1:
                    log("  订阅 %s 失败(%s)，重试" % (name, type(e).__name__))
        if raw is None:
            cache = os.path.join(CACHE_DIR, name + ".txt")
            if os.path.exists(cache):
                raw = open(cache, encoding="utf-8").read()
                log("  订阅 %s 拉取失败，用仓库缓存" % name)
        if raw:
            ls = [l.strip() for l in raw.splitlines() if "://" in l]
            if not ls:
                try:
                    ls = [l.strip() for l in b64d(raw).splitlines() if "://" in l]
                except Exception:
                    ls = []
            lines += ls
    return lines


# ---------- 2. sing-box 配置 ----------

def tls_block(d):
    sec = d.get("tls") or ""
    if sec not in ("tls", "reality"):
        return None
    net = d.get("net") or "tcp"
    if net == "ws":
        alpn = ["http/1.1"]
    elif net == "grpc":
        alpn = ["h2"]
    else:
        alpn = ["h2", "http/1.1"]
    t = {"enabled": True, "server_name": d.get("sni") or d["host"], "insecure": True, "alpn": alpn}
    if d.get("fp"):
        t["utls"] = {"enabled": True, "fingerprint": d["fp"]}
    if sec == "reality" and d.get("pbk"):
        t.pop("insecure", None)
        t["utls"] = {"enabled": True, "fingerprint": d.get("fp") or "chrome"}
        t["reality"] = {"enabled": True, "public_key": d["pbk"], "short_id": d.get("sid") or ""}
    return t


def transport(d):
    net = d.get("net") or "tcp"
    if net == "ws":
        return {"type": "ws", "path": d.get("path") or "/",
                "headers": {"Host": d["hdrt"] or d["host"]}}
    if net == "grpc":
        return {"type": "grpc", "service_name": (d.get("path") or "/").lstrip("/")}
    if net in ("tcp", "", "http"):
        return None
    return "unsupported"


def build(d, port, with_tun=False):
    p = d["proto"]
    ob = {"tag": "p1", "server": d["host"], "server_port": int(d["port"])}
    if p == "vless":
        ob.update(type="vless", uuid=d["uuid"])
        if d.get("flow"):
            ob["flow"] = d["flow"]
    elif p == "vmess":
        ob.update(type="vmess", uuid=d["uuid"], alter_id=int(d.get("aid") or 0),
                  security=d.get("scy") or "auto")
    elif p == "trojan":
        ob.update(type="trojan", password=d["pwd"])
    elif p == "ss":
        ob.update(type="shadowsocks", method=d["method"], password=d["pwd"])
    elif p == "hysteria2":
        ob.update(type="hysteria2", password=d["pwd"])
        ob["tls"] = {"enabled": True, "server_name": d.get("sni") or d["host"], "insecure": True,
                     "alpn": ["h3"]}
    elif p == "tuic":
        ob.update(type="tuic", uuid=d["uuid"], password=d["pwd"])
        ob["tls"] = {"enabled": True, "server_name": d.get("sni") or d["host"], "insecure": True,
                     "alpn": ["h3"]}
    elif p == "anytls":
        ob.update(type="anytls", password=d["pwd"])
    else:
        return None
    tr = transport(d)
    if tr == "unsupported":
        return None
    if tr:
        ob["transport"] = tr
    tb = tls_block(d)
    if tb:
        ob["tls"] = tb
    inbounds = [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": port}]
    if with_tun:
        inbounds.append({
            "type": "tun", "tag": "tun-in", "interface_name": "singbox-tun",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 9000, "auto_route": True, "strict_route": True, "stack": "mixed",
        })
    return {"log": {"level": "error"},
            "inbounds": inbounds,
            "outbounds": [ob, {"type": "direct", "tag": "direct"}],
            "route": {"final": "p1", "auto_detect_interface": True}}


# ---------- 3. 测试 ----------

def tcp_ok(n, timeout=3.0):
    try:
        s = socket.create_connection((n["host"], n["port"]), timeout)
        s.close()
        return True
    except Exception:
        return False


def _port_open(port):
    s = socket.socket()
    s.settimeout(0.3)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def _start(cfg, idx):
    port = 23000 + idx
    cfg["inbounds"][0]["listen_port"] = port
    cp = os.path.join(PROXY_DIR, "c%d.json" % idx)
    json.dump(cfg, open(cp, "w", encoding="utf-8"), ensure_ascii=False)
    p = subprocess.Popen([SING, "run", "-c", cp],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        time.sleep(0.1)
        if p.poll() is not None or _port_open(port):
            break
    return p, port


def _test_sites(port):
    px = "http://127.0.0.1:%d" % port
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": px, "https": px}))
    for host, path, okcodes in SITES:
        try:
            r = op.open("https://%s%s" % (host, path), timeout=12)
            if r.status not in okcodes:
                return False
        except Exception:
            return False
    return True


def _speed(port):
    px = "http://127.0.0.1:%d" % port
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": px, "https": px}))
    try:
        t0 = time.time()
        r = op.open(SPEED_URL, timeout=25)
        d = r.read(SPEED_BYTES + 65536)
        dt = time.time() - t0
        return len(d) / dt / 1024.0
    except Exception:
        return 0.0


def test_node(item):
    idx, n = item
    cfg = build(n, 23000 + idx)
    if not cfg:
        return None
    p, port = _start(cfg, idx)
    try:
        if p.poll() is not None or not _port_open(port):
            return None
        if not _test_sites(port):
            return None
        sp = _speed(port)
        if sp <= 0:
            return None
        return dict(n, speed=round(sp, 1))
    finally:
        try:
            p.kill()
        except Exception:
            pass
        try:
            os.remove(os.path.join(PROXY_DIR, "c%d.json" % idx))
        except Exception:
            pass


# ---------- 4. 输出 ----------

def split_cfg(port):
    cfg = json.load(open(os.path.join(PROXY_DIR, "config1.json"), encoding="utf-8"))
    return {
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [o for o in cfg.get("outbounds", []) if o.get("type") != "direct"] +
                     [{"type": "direct", "tag": "direct"}],
        "route": {
            "rules": [
                {"ip_is_private": True, "outbound": "direct"},
                {"domain_suffix": CN_SUFFIXES, "outbound": "direct"},
            ],
            "final": "p1",
            "auto_detect_interface": True,
        },
    }


def main():
    log("== refresh_linux.py ==")
    log("[1/4] 拉取订阅")
    lines = fetch_all()
    nodes, seen = [], set()
    for l in lines:
        n = parse(l)
        if not n:
            continue
        k = (n["proto"], n["host"], n["port"])
        if k in seen:
            continue
        seen.add(k)
        nodes.append(n)
    log("  去重后 %d 个节点" % len(nodes))
    if not nodes:
        log("没有节点，退出")
        return 1

    log("[2/4] TCP 初筛")
    with cf.ThreadPoolExecutor(max_workers=64) as ex:
        alive = [n for n, ok in zip(nodes, ex.map(lambda n: tcp_ok(n), nodes)) if ok]
    log("  TCP 可达 %d" % len(alive))

    log("[3/4] 握手 + 真实站点 + 测速 (并发 6)")
    good = []
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        for k, r in enumerate(ex.map(test_node, enumerate(alive)), 1):
            if r:
                good.append(r)
            if k % 20 == 0:
                log("  %d/%d  已通过 %d" % (k, len(alive), len(good)))
    good.sort(key=lambda r: -r["speed"])
    log("  三站全通 + 测速成功: %d" % len(good))
    for r in good[:12]:
        log("    %6.1f KB/s  %-8s %-34s %s:%s" % (
            r["speed"], r["proto"], (r.get("name") or "")[:34], r["host"], r["port"]))

    if not good:
        log("没有可用节点，不覆盖现有配置")
        return 1

    log("[4/4] 写入 proxy/config1-6 + ag.json")
    for old in glob.glob(os.path.join(PROXY_DIR, "config*.json")):
        if re.search(r"config(\d+)\.json$", old):
            try:
                os.remove(old)
            except Exception:
                pass
    for i, r in enumerate(good[:6], 1):
        path = os.path.join(PROXY_DIR, "config%d.json" % i)
        json.dump(build(r, HTTP_PORT, with_tun=False), open(path, "w", encoding="utf-8"),
                  ensure_ascii=False, indent=2)
        log("  config%d <- %-8s %s:%s  %.1f KB/s" % (
            i, r["proto"], r["host"], r["port"], r["speed"]))

    ag = split_cfg(HTTP_PORT)
    json.dump(ag, open(os.path.join(PROXY_DIR, "ag.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    json.dump(ag, open(os.path.join(OUT_DIR, "ag.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    meta = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "count": len(good[:6]),
        "nodes": [{"proto": r["proto"], "name": r.get("name", ""), "host": r["host"],
                   "port": r["port"], "speed_kbps": r["speed"]} for r in good[:6]],
    }
    json.dump(meta, open(os.path.join(OUT_DIR, "meta.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    log("完成: out/ag.json (%d 个节点链)" % len(good[:6]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
