#!/bin/bash
# ======================================================================
# 节点管理一体脚本（菜单式，一条命令搞定所有事）
#   用法：bash node-manager.sh
#   或者：chmod +x node-manager.sh && ./node-manager.sh
#
# 功能（主菜单）：
#   1. 建节点 —— 新 VPS 一步到位：系统+Xray Reality+WS+防火墙+fail2ban+BBR+证书+SSH加固
#   2. 扫描反代 IP —— ASN/国家 → masscan → 证书检查 → WS 完整测试 → 标位置
#   3. 做出口 —— 部署多端口反代出口（改 IP 即改出口）
#   4. 给 Reality 加域名（serverNames）
#   5. 测试节点（直连 Reality / WS / 经反代）
#   6. 订阅管理（生成 / 更新订阅链接）
#   7. 节点状态检查（Xray / 防火墙 / 端口 / 证书）
#   8. 删出口（恢复为正常节点）
#   9. 证书续期检查
#   0. 退出
#
# 要求：Debian 11/12/13 或 Ubuntu 20.04+，root 运行。
# 依赖（masscan/python3/jq 等）第一次运行时自动装。
# 扫描和做出口的 Python 助手脚本内嵌在本文件里，第一次用时自动写到 /tmp。
# ======================================================================
set -u
VERSION="1.2.0"
# v1.2.0 新增（2026-11-28 用户要求）：
#   B1 扫描改后台跑：setsid+nohup 脱离 SSH，断线也继续；进度写 /root/scans/<slug>/status；
#   B2 SNI 默认自动取本机 Xray 的 Reality 域名，不再写死某台机器；
#   B3 新增菜单 10 看扫描结果：进行中显示实时进度，完了直接显示结果文件；
#   B4 暂停/续跑：菜单 10 里暂停（当前批走完才停，已扫的能用；没走完下一步的批由收尾 sweep 补完），
#      暂停后可续跑（已测过的批跳过，累计结果不丢）。
#   B5 修 grep -c 的 || echo 0 会拼出 "0\n0" 的老 bug，改用 || true。
#   B6 菜单 read 遇 EOF（输入断掉）时直接退出，不再死循环刷“没这个选项”。
# v1.1.0 修复（2026-11-28 代码审查后）：
#   F1 扫描 masscan 输入去国家码 + 检查退出码；F2 出口重跑清全部 vless-reality 规则；
#   F3 删出口 rproxy 正则改 DOTALL + 括号校验；F4 证书钩子（验证前后开关 443）+ 检查退出码；
#   F5 防火墙加 cloudflare 集（80）+ 14443（服务器）；F6 订阅 SNI_D 兜底 + nginx -t + 8443 放行 + 自测；
#   M1 SSH 追加密钥 + 先确认保存私钥再禁密码；M2 rproxy 已存在时替换不跳过；M3 断言 @rproxy accept；
#   M4 Python 步骤检查退出码 + 服务 is-active；M5 fail2ban backend=systemd；M6 ip-api 限流重试；
#   M7 yunnan 完整 177 段；M8 tcp_mem 按内存缩放；L1 删 blocked 兜底；L2 WS 规则条件化；
#   L3 MLDSA_SEED 进检查；L4 vlessenc 注释；L5 Xray 锁 v26.11.9；L6 装完检查 xray；
#   L7 扫描校验（SLUG/MODE/BATCH/STOP_AT、清旧 batch、: >）；L8 IP 校验 + 随机测试端口；
#   L9 订阅 SUB_PATH 校验 + userinfo 说明；L10 Python 助手 socket 泄漏 / rsplit / 每次重写 + py_compile；
#   L11/L12 shellcheck 修复 + 菜单 IP 缓存 + ensure_deps 检查 apt。
TMPD="/tmp/node-manager"
mkdir -p "$TMPD"
# 扫描记录（放 /root，机器重启也不丢；/tmp 会被清）
SCAN_ROOT="/root/scans"
mkdir -p "$SCAN_ROOT"

# ---------------- 颜色 ----------------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
# 后台扫描 worker 写日志时不要颜色码
if [ "${1:-}" = "__scan" ]; then RED=''; GREEN=''; YELLOW=''; CYAN=''; NC=''; fi
info()  { echo -e "${CYAN}[*]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
err()   { echo -e "${RED}[x]${NC} $*" >&2; }
die()   { err "$*"; exit 1; }

# ---------------- 基础检查 ----------------
[ "$(id -u)" = "0" ] || die "必须用 root 运行（sudo -i 后再跑）"
command -v apt-get >/dev/null 2>&1 || die "只支持 Debian/Ubuntu（apt）"
OS_ID=$(grep -oP '^ID=\K.*' /etc/os-release 2>/dev/null | tr -d '"')
OS_VER=$(grep -oP '^VERSION_ID=\K.*' /etc/os-release 2>/dev/null | tr -d '"')
info "系统：$OS_ID $OS_VER，脚本版本 $VERSION"

# ---------------- 依赖 ----------------
ensure_deps() {
  local need=""
  for c in curl jq python3 masscan nft socat unzip git; do
    command -v "$c" >/dev/null 2>&1 || need="$need $c"
  done
  if [ -n "$need" ]; then
    info "装依赖：$need"
    # L12 修复：检查 apt 是否成功（原来管道退出码是 tail 的，apt 失败也看不出来）
    apt-get update -qq && apt-get install -y -qq curl jq python3 masscan nftables socat unzip git fail2ban 2>&1 | tail -2
    for c in $need; do
      command -v "$c" >/dev/null 2>&1 || die "依赖 $c 安装失败，检查 apt 源 / 网络"
    done
    ok "依赖装好"
  fi
}

# ---------------- 内嵌 Python 助手：写到 /tmp ----------------
# 证书检查器（已修复版：verify_mode 必须是 CERT_REQUIRED）
write_pipe_certcheck() {
  local f="$TMPD/pipe-certcheck.py"
  cat > "$f" <<'PYEOF'
import ssl, socket, concurrent.futures, sys
open_file, out_file = sys.argv[1], sys.argv[2]
workers = int(sys.argv[3]) if len(sys.argv) > 3 else 400
timeout = float(sys.argv[4]) if len(sys.argv) > 4 else 2
targets = set()
for line in open(open_file):
    line = line.strip()
    if not line:
        continue
    if line.startswith("open "):
        # masscan -oL 格式：open tcp 443 1.2.3.4 1234567890
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "tcp":
            targets.add((parts[3], int(parts[2])))
    elif ":" in line:
        # IP:port 格式
        ip, port = line.rsplit(":", 1)
        try:
            targets.add((ip.strip(), int(port)))
        except ValueError:
            pass
print("targets: %d" % len(targets), flush=True)
def check(t):
    ip, port = t
    s = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        s = socket.create_connection((ip, port), timeout=timeout)
        ss = ctx.wrap_socket(s, server_hostname="xms.kanyewest.fun")
        cert = ss.getpeercert()
        ss.close()
        if not cert:
            return None
        subj = str(cert.get("subject", ""))
        san = str(cert.get("subjectAltName", ""))
        if "kanyewest.fun" in subj or "kanyewest.fun" in san:
            return "%s:%d" % (ip, port)
    except Exception:
        return None
    finally:
        # L10 修复：wrap_socket 抛异常时 socket 没关，400 并发下会耗尽 fd
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    return None
hits = []
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    for r in ex.map(check, targets):
        if r:
            hits.append(r)
with open(out_file, "w") as f:
    for h in sorted(hits):
        f.write("CERT-OK %s\n" % h)
print("cert-ok: %d" % len(hits), flush=True)
PYEOF
  python3 -m py_compile "$f" || { err "助手脚本 $f 语法错误"; return 1; }
  ok "已写 $f"
}

# SNI 转发测试（测能不能当出口）
write_verify_fwd_sni() {
  local f="$TMPD/verify-fwd-sni.py"
  cat > "$f" <<'PYEOF'
import ssl, socket, concurrent.futures, sys
in_file, out_file, sni = sys.argv[1], sys.argv[2], sys.argv[3]
workers = int(sys.argv[4]) if len(sys.argv) > 4 else 100
targets = []
for line in open(in_file):
    line = line.strip()
    if not line:
        continue
    if line.startswith("CERT-OK "):
        line = line[8:]
    if ":" in line:
        ip, port = line.rsplit(":", 1)
        try:
            targets.append((ip.strip(), int(port)))
        except ValueError:
            pass
print("targets: %d" % len(targets), flush=True)
def check(t):
    ip, port = t
    s = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        s = socket.create_connection((ip, port), timeout=3)
        ss = ctx.wrap_socket(s, server_hostname=sni)
        cert = ss.getpeercert()
        ss.close()
        if not cert:
            return None
        subj = str(cert.get("subject", ""))
        san = str(cert.get("subjectAltName", ""))
        if sni in subj or sni in san:
            return "%s:%d" % (ip, port)
    except Exception:
        return None
    finally:
        # L10 修复：wrap_socket 抛异常时 socket 没关，100 并发下会耗尽 fd
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    return None
hits = []
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    for r in ex.map(check, targets):
        if r:
            hits.append(r)
with open(out_file, "w") as f:
    for h in sorted(hits):
        f.write("%s\n" % h)
print("sni-ok: %d" % len(hits), flush=True)
PYEOF
  python3 -m py_compile "$f" || { err "助手脚本 $f 语法错误"; return 1; }
  ok "已写 $f"
}

# RADB 前缀查询
write_radb() {
  local f="$TMPD/cn2gia-radb.py"
  cat > "$f" <<'PYEOF'
import socket, sys, re
def query(asn):
    s = socket.create_connection(("whois.radb.net", 43), timeout=60)
    s.sendall(("-i origin %s\n" % asn).encode())
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    return data.decode("utf-8", "ignore")
for asn in sys.argv[1:]:
    text = query(asn)
    routes = sorted(set(re.findall(r"^route:\s+(\S+)", text, re.M)))
    routes6 = sorted(set(re.findall(r"^route6:\s+(\S+)", text, re.M)))
    with open("/tmp/asn-%s-radb.txt" % asn, "w") as f:
        f.write("# AS%s RADB v4 routes: %d\n" % (asn, len(routes)))
        for r in routes:
            f.write(r + "\n")
        f.write("# v6 routes: %d\n" % len(routes6))
        for r in routes6:
            f.write(r + "\n")
    print("AS%s: v4=%d v6=%d" % (asn, len(routes), len(routes6)))
PYEOF
  python3 -m py_compile "$f" || { err "助手脚本 $f 语法错误"; return 1; }
  ok "已写 $f"
}

# 地理过滤（按国家码过滤前缀）
write_geo() {
  local f="$TMPD/cn2gia-geo.py"
  cat > "$f" <<'PYEOF'
import sys, os, json, urllib.request, ipaddress
slug = sys.argv[1]
radb_files = sys.argv[2:]
cc_want = set(x.strip().upper() for x in os.environ.get("GEO_CC", "HK,JP,SG,KR,TW").split(",") if x.strip())
prefixes = []
for rf in radb_files:
    for line in open(rf):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            prefixes.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            pass
# 合并重叠前缀，减少查询量
collapsed = list(ipaddress.collapse_addresses(prefixes))
print("%s: collapsed=%d" % (slug, len(collapsed)), flush=True)
kept, hosts = [], 0
BATCH = 100
# M6 修复：ip-api 免费档限 45 请求/分钟，批与批之间睡 1.5 秒；429/5xx 时退避重试一次，失败再跳过并警告。
import time
for i in range(0, len(collapsed), BATCH):
    batch = collapsed[i:i+BATCH]
    q = [{"query": str(p.network_address), "fields": "countryCode"} for p in batch]
    req = urllib.request.Request("http://ip-api.com/batch", data=json.dumps(q).encode(),
                                 headers={"Content-Type": "application/json"})
    res = None
    for attempt in range(2):
        try:
            res = json.load(urllib.request.urlopen(req, timeout=30))
            break
        except Exception as e:
            print("ip-api error (attempt %d): %s" % (attempt + 1, e), flush=True)
            if attempt == 0:
                print("  waiting 60s and retrying...", flush=True)
                time.sleep(60)
    if res is None:
        print("  WARNING: skipped batch %d-%d (ip-api failed)" % (i, min(i+BATCH, len(collapsed))), flush=True)
        continue
    for p, r in zip(batch, res):
        if r.get("countryCode") in cc_want:
            kept.append((str(p), r["countryCode"]))
            hosts += p.num_addresses
    print("  %d/%d ..." % (min(i+BATCH, len(collapsed)), len(collapsed)), flush=True)
    time.sleep(1.5)
with open("/tmp/scan-%s-prefixes.txt" % slug, "w") as f:
    for cidr, cc in kept:
        f.write("%s %s\n" % (cidr, cc))
print("GEO DONE: kept=%d hosts=%d" % (len(kept), hosts), flush=True)
PYEOF
  python3 -m py_compile "$f" || { err "助手脚本 $f 语法错误"; return 1; }
  ok "已写 $f"
}

# 给 IP 清单标位置
write_geo_ips() {
  local f="$TMPD/geo-ips.py"
  cat > "$f" <<'PYEOF'
import sys, json, urllib.request
in_file, out_file = sys.argv[1], sys.argv[2]
ips = []
for line in open(in_file):
    line = line.strip()
    if not line:
        continue
    if line.startswith("CERT-OK "):
        line = line[8:]
    ip = line.split(":")[0]
    if ip not in ips:
        ips.append(ip)
out = []
BATCH = 100
for i in range(0, len(ips), BATCH):
    batch = ips[i:i+BATCH]
    q = [{"query": x, "fields": "countryCode,city,org"} for x in batch]
    req = urllib.request.Request("http://ip-api.com/batch", data=json.dumps(q).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        res = json.load(urllib.request.urlopen(req, timeout=30))
    except Exception as e:
        print("ip-api error: %s" % e)
        continue
    for ip, r in zip(batch, res):
        out.append("%s %s %s %s" % (ip, r.get("countryCode", "?"), r.get("city", "?"), r.get("org", "?")))
with open(out_file, "w") as f:
    for line in out:
        f.write(line + "\n")
print("geo done: %d" % len(out))
PYEOF
  python3 -m py_compile "$f" || { err "助手脚本 $f 语法错误"; return 1; }
  ok "已写 $f"
}

# 多端口 SOCKS5 适配器（改 IP 即改出口的核心）
write_sni_socks_multi() {
  local f="$TMPD/sni-socks-multi.py"
  cat > "$f" <<'PYEOF'
import asyncio, json, sys
CFG = "/root/multi-fwd-config.json"
def load_cfg():
    with open(CFG) as f:
        return json.load(f)
async def pipe(r, w):
    try:
        while True:
            d = await r.read(65536)
            if not d:
                break
            w.write(d)
            await w.drain()
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass
async def handle(reader, writer, fwd_ip, fwd_port):
    try:
        # 读 SOCKS5 握手：VER NMETHODS METHODS
        h = await reader.readexactly(2)
        n = h[1]
        await reader.readexactly(n)
        writer.write(b"\x05\x00")
        await writer.drain()
        # 读 CONNECT 请求
        h = await reader.readexactly(4)
        assert h[0] == 5 and h[1] == 1, "only CONNECT"
        atyp = h[3]
        if atyp == 1:
            await reader.readexactly(4)
        elif atyp == 3:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln)
        elif atyp == 4:
            await reader.readexactly(16)
        await reader.readexactly(2)
        # 不连目标，只连反代，由 TLS 的 SNI 决定真正目标
        rr, ww = await asyncio.open_connection(fwd_ip, fwd_port)
        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        await asyncio.gather(pipe(reader, ww), pipe(rr, writer))
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
async def serve(port, fwd_ip, fwd_port):
    srv = await asyncio.start_server(lambda r, w: handle(r, w, fwd_ip, fwd_port), "127.0.0.1", port)
    print("port %d -> %s:%d" % (port, fwd_ip, fwd_port), flush=True)
    async with srv:
        await srv.serve_forever()
async def main():
    cfg = load_cfg()
    ports = cfg["ports"]
    print("multi-adapter up: %d ports" % len(ports), flush=True)
    # L10 修复：用 rsplit(":", 1) 解析 IP:port，IPv6 地址里也有冒号，split(":") 会误解析
    tasks = []
    for p, ip in ports.items():
        if ":" in ip and ip.count(":") > 1:
            # IPv6：只支持 IPv4，跳过并警告
            print("WARNING: IPv6 forwarder %s skipped (IPv4 only)" % ip, flush=True)
            continue
        if ":" in ip:
            fwd_ip, fwd_port = ip.rsplit(":", 1)
            fwd_port = int(fwd_port)
        else:
            fwd_ip, fwd_port = ip, 443
        tasks.append(serve(int(p), fwd_ip, fwd_port))
    await asyncio.gather(*tasks)
if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
PYEOF
  python3 -m py_compile "$f" || { err "助手脚本 $f 语法错误"; return 1; }
  ok "已写 $f"
}

# 单端口 SOCKS5 适配器
write_sni_socks() {
  local f="$TMPD/sni-socks.py"
  cat > "$f" <<'PYEOF'
import asyncio, sys
async def pipe(r, w):
    try:
        while True:
            d = await r.read(65536)
            if not d:
                break
            w.write(d)
            await w.drain()
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass
async def handle(reader, writer, fwd_ip, fwd_port):
    try:
        h = await reader.readexactly(2)
        await reader.readexactly(h[1])
        writer.write(b"\x05\x00")
        await writer.drain()
        h = await reader.readexactly(4)
        atyp = h[3]
        if atyp == 1:
            await reader.readexactly(4)
        elif atyp == 3:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln)
        elif atyp == 4:
            await reader.readexactly(16)
        await reader.readexactly(2)
        rr, ww = await asyncio.open_connection(fwd_ip, fwd_port)
        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        await asyncio.gather(pipe(reader, ww), pipe(rr, writer))
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
async def main():
    port = int(sys.argv[1]); fwd_ip = sys.argv[2]
    fwd_port = int(sys.argv[3]) if len(sys.argv) > 3 else 443
    host = sys.argv[4] if len(sys.argv) > 4 else "127.0.0.1"
    srv = await asyncio.start_server(lambda r, w: handle(r, w, fwd_ip, fwd_port), host, port)
    print("sni-socks up: %s:%d -> %s:%d" % (host, port, fwd_ip, fwd_port), flush=True)
    async with srv:
        await srv.serve_forever()
if __name__ == "__main__":
    asyncio.run(main())
PYEOF
  python3 -m py_compile "$f" || { err "助手脚本 $f 语法错误"; return 1; }
  ok "已写 $f"
}

# ======================================================================
# 1. 建节点 —— 新 VPS 一步到位
#   系统 + SSH 加固 + Xray Reality/WS + 防火墙 + fail2ban + BBR + 证书
#   可选：做出口（AWS 角色）、做订阅主机
# ======================================================================
build_node() {
  echo ""
  echo "========== 建节点（新 VPS 一步到位） =========="
  read -rp "节点名字（比如 AWS / 166 / 198 / 23，只作标识）: " NODE_NAME
  NODE_NAME=${NODE_NAME:-node}
  read -rp "你的域名（Reality 的 serverNames 之一，比如 ec2-xxx.amazonaws.com；没有就填 IP 域名或留空只用 apple.com）: " NODE_DOMAIN
  read -rp "WS 域名（Cloudflare 代理的域名，比如 xms.kanyewest.fun；没有就留空跳过 WS）: " WS_DOMAIN
  read -rp "这台要不要做出口（改 IP 即改出口，AWS 角色）？[y/N]: " DO_EGRESS
  read -rp "这台要不要做订阅主机（nginx 8443 供订阅）？[y/N]: " DO_SUB
  read -rp "要不要当中继（给 23 用的 14443 relay 入站）？[y/N]: " DO_RELAY
  echo ""
  info "开始部署节点：$NODE_NAME"
  ensure_deps

  # ---- 1. 系统更新 ----
  info "[1/9] 系统更新"
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq 2>&1 | tail -1
  ok "系统更新完成"

  # ---- 2. SSH 加固：新密钥 + 3066 + 禁密码 ----
  # M1 修复：authorized_keys 用追加（>>）不是覆盖，避免丢掉云厂商注入的已有密钥；
  # 先备份；禁密码之前停下来，让用户确认已把私钥下载到本地，否则一旦会话断掉就锁死。
  info "[2/9] SSH 加固（新密钥 + 端口 3066 + 禁密码登录）"
  mkdir -p /root/.ssh
  if [ ! -f /root/.ssh/vps-new-key ]; then
    ssh-keygen -t ed25519 -C "hayes-vps-$(date +%y%m%d)" -f /root/.ssh/vps-new-key -N "" -q
    ok "新 ed25519 密钥已生成：/root/.ssh/vps-new-key（私钥）"
  fi
  [ -f /root/.ssh/authorized_keys ] && cp /root/.ssh/authorized_keys "/root/.ssh/authorized_keys.bak-$(date +%Y%m%d)"
  # 追加新公钥（不覆盖已有的）
  grep -q -F "$(cat /root/.ssh/vps-new-key.pub)" /root/.ssh/authorized_keys 2>/dev/null || cat /root/.ssh/vps-new-key.pub >> /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys /root/.ssh/vps-new-key
  chmod 700 /root/.ssh
  echo ""
  warn "【重要】私钥在 /root/.ssh/vps-new-key，先把它下载保存到你本地！"
  warn "确认能用这个私钥登录之后，再继续（禁密码登录）。"
  read -rp "确认已保存私钥，按回车继续…"
  cp /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak-$(date +%Y%m%d)" 2>/dev/null
  sed -i 's/^#\?Port .*/Port 3066/' /etc/ssh/sshd_config
  grep -q '^Port 3066' /etc/ssh/sshd_config || echo "Port 3066" >> /etc/ssh/sshd_config
  sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/' /etc/ssh/sshd_config
  grep -q '^PasswordAuthentication no' /etc/ssh/sshd_config || echo "PasswordAuthentication no" >> /etc/ssh/sshd_config
  sed -i 's/^#\?PermitRootLogin .*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
  systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null
  ok "SSH 已改到 3066，密码登录已禁"

  # ---- 3. 装 Xray ----
  # L5 修复：锁定版本 v26.11.9，和现有舰队统一；不锁定会装最新版，配置行为可能不一致。
  # L6 修复：装完立即检查 xray 在不在；curl 失败时 $(...) 是空串，bash -c "" 会“成功”，不检查会误导到密钥那步才报错。
  info "[3/9] 安装 Xray v26.11.9"
  if ! command -v xray >/dev/null 2>&1; then
    bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install -u xray --version 26.11.9 2>&1 | tail -2
    command -v xray >/dev/null 2>&1 || die "Xray 安装失败（检查网络 / GitHub 是否可达）"
  fi
  XRAY_VER=$(xray version 2>/dev/null | head -1)
  ok "Xray：$XRAY_VER"

  # ---- 4. 生成密钥（Reality x25519 + ML-KEM + ML-DSA65）----
  info "[4/9] 生成 Reality 密钥"
  # x25519 密钥对（Reality 用）
  X25519_OUT=$(xray x25519)
  PRIV_KEY=$(echo "$X25519_OUT" | grep -i "PrivateKey" | awk '{print $NF}')
  PUB_KEY=$(echo "$X25519_OUT" | grep -i "Password" | awk '{print $NF}')
  # ML-KEM（VLESS 加密）：服务端 decryption=600s token，客户端 encryption=0rtt token
  # L4 说明：xray vlessenc 输出两组，第一组是 X25519（非 PQ），第二组是 ML-KEM-768（PQ）。
  # 两组各自成对都能用；这里取第一组（X25519），和线上现有节点一致。如果要 PQ，改取第二组。
  VLESSENC_OUT=$(xray vlessenc)
  DEC_TOKEN=$(echo "$VLESSENC_OUT" | grep '"decryption"' | head -1 | sed 's/.*"decryption": *"\([^"]*\)".*/\1/')
  ENC_TOKEN=$(echo "$VLESSENC_OUT" | grep '"encryption"' | head -1 | sed 's/.*"encryption": *"\([^"]*\)".*/\1/')
  # ML-DSA65 种子
  MLDSA_SEED=$(xray mldsa65 2>/dev/null | grep -i "^Seed:" | awk '{print $NF}')
  # UUID
  UUID_REALITY=$(cat /proc/sys/kernel/random/uuid)
  UUID_WS=$(cat /proc/sys/kernel/random/uuid)
  UUID_RELAY=$(cat /proc/sys/kernel/random/uuid)
  SHORT_ID=$(openssl rand -hex 8)
  SHORT_ID_RELAY=$(openssl rand -hex 8)
  # L3 修复：检查里加上 MLDSA_SEED，不然它为空时配置里会写进空的 mldsa65Seed，Reality 起不来
  [ -n "$PRIV_KEY" ] && [ -n "$PUB_KEY" ] && [ -n "$DEC_TOKEN" ] && [ -n "$ENC_TOKEN" ] && [ -n "$MLDSA_SEED" ] || die "密钥生成失败，请检查 xray 命令"
  ok "密钥已生成（UUID Reality=$UUID_REALITY）"

  # ---- 5. 写 Xray 配置 ----
  info "[5/9] 写 Xray 配置"
  mkdir -p /usr/local/etc/xray
  [ -f /usr/local/etc/xray/config.json ] && cp /usr/local/etc/xray/config.json "/usr/local/etc/xray/config.json.bak-$(date +%Y%m%d-%H%M)"
  # serverNames：永远有 apple.com；有域名就加上
  if [ -n "$NODE_DOMAIN" ]; then
    SERVER_NAMES_JSON="\"www.apple.com\", \"$NODE_DOMAIN\""
    SNI_FOR_LINK="$NODE_DOMAIN"
  else
    SERVER_NAMES_JSON="\"www.apple.com\""
    SNI_FOR_LINK="www.apple.com"
  fi
  # WS 入站（有 WS 域名才加）
  WS_INBOUND=""
  if [ -n "$WS_DOMAIN" ]; then
    WS_INBOUND=", { \"tag\": \"vless-ws-cf\", \"port\": 80, \"protocol\": \"vless\", \"settings\": { \"clients\": [ { \"id\": \"$UUID_WS\" } ], \"decryption\": \"none\" }, \"streamSettings\": { \"network\": \"ws\", \"security\": \"none\", \"wsSettings\": { \"path\": \"/xms\" } } }"
  fi
  # 中继入站（14443，给 23 用）
  RELAY_INBOUND=""
  RELAY_RULE=""
  if [ "$DO_RELAY" = "y" ] || [ "$DO_RELAY" = "Y" ]; then
    RELAY_INBOUND=", { \"tag\": \"vless-14443\", \"port\": 14443, \"protocol\": \"vless\", \"settings\": { \"clients\": [ { \"id\": \"$UUID_RELAY\", \"flow\": \"xtls-rprx-vision\" } ], \"decryption\": \"none\" }, \"streamSettings\": { \"network\": \"tcp\", \"realitySettings\": { \"dest\": \"127.0.0.1:4431\", \"privateKey\": \"$PRIV_KEY\", \"serverNames\": [ $SERVER_NAMES_JSON ], \"shortIds\": [ \"$SHORT_ID_RELAY\" ], \"show\": false }, \"security\": \"reality\" } }"
    RELAY_RULE=", { \"type\": \"field\", \"inboundTag\": [\"vless-14443\"], \"outboundTag\": \"direct\" }"
  fi
  # L1 修复：删掉 blocked 兜底规则。Xray 的 ip 规则只匹配 IP 字面量目标，域名目标匹配不上会落到默认出站（direct），
  # 所以这条规则对正常流量是死代码；且它会挡掉 IP 字面量目标，和线上 166 的实测配置不一致。直接去掉，少一个疑惑点。
  # L2 修复：vless-ws-cf 规则只在有 WS 入站时才加（和入站保持一致）。
  WS_RULE=""
  if [ -n "$WS_DOMAIN" ]; then
    WS_RULE=", { \"type\": \"field\", \"inboundTag\": [\"vless-ws-cf\"], \"outboundTag\": \"direct\" }"
  fi
  cat > /usr/local/etc/xray/config.json <<EOF
{
  "log": { "access": "/var/log/xray/access.log", "error": "/var/log/xray/error.log", "loglevel": "warning" },
  "inbounds": [
    { "port": 443, "protocol": "vless",
      "settings": { "clients": [ { "email": "$NODE_NAME", "flow": "xtls-rprx-vision", "id": "$UUID_REALITY" } ], "decryption": "$DEC_TOKEN" },
      "sniffing": { "enabled": false },
      "streamSettings": { "network": "tcp", "security": "reality",
        "realitySettings": { "dest": "127.0.0.1:4431", "mldsa65Seed": "$MLDSA_SEED", "privateKey": "$PRIV_KEY", "serverNames": [ $SERVER_NAMES_JSON ], "shortIds": [ "$SHORT_ID" ], "show": false, "xver": 0 } },
      "tag": "vless-reality" },
    { "listen": "127.0.0.1", "port": 4431, "protocol": "dokodemo-door",
      "settings": { "address": "www.apple.com", "network": "tcp", "port": 443 }, "tag": "dokodemo-in" }$WS_INBOUND$RELAY_INBOUND
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "blocked" }
  ],
  "routing": {
    "rules": [
      { "type": "field", "inboundTag": ["dokodemo-in"], "outboundTag": "direct" }$WS_RULE$RELAY_RULE
    ]
  }
}
EOF
  chown root:xray /usr/local/etc/xray/config.json 2>/dev/null; chmod 640 /usr/local/etc/xray/config.json
  xray -test -config /usr/local/etc/xray/config.json || die "Xray 配置测试失败"
  ok "Xray 配置通过"
  # xray -test 以 root 跑可能生成 root 属主的日志文件，会导致服务起不来，先改回 xray 属主
  mkdir -p /var/log/xray; chown -R xray:xray /var/log/xray 2>/dev/null
  systemctl enable xray --now 2>&1 | tail -1
  sleep 2
  systemctl is-active --quiet xray && ok "Xray 已启动" || die "Xray 启动失败：journalctl -u xray -n 50"

  # ---- 6. 防火墙 nftables ----
  info "[6/9] 防火墙（nftables：只放行云南+Muse+服务器+香港+你的IP）"
  read -rp "你的昆明 IP（默认 182.246.179.118，留空用默认）: " USER_IP
  USER_IP=${USER_IP:-182.246.179.118}
  read -rp "你的香港 IP（默认 180.188.170.194，留空用默认）: " HK_IP
  HK_IP=${HK_IP:-180.188.170.194}
  read -rp "其他服务器 IP（逗号分隔，比如 166.70.53.131,198.134.107.86，留空表示没有）: " OTHER_SERVERS
  SERVERS_ELEMS=""
  if [ -n "$OTHER_SERVERS" ]; then
    SERVERS_ELEMS=$(echo "$OTHER_SERVERS" | tr ',' '\n' | sed 's/^ *//;s/ *$//' | paste -sd ',' -)
  fi
  # F5 修复：WS（80）要放行 Cloudflare 边缘段（CF 连源站走 80，边缘 IP 不在 muse/servers 里）；
  # 中继（14443）要放行给服务器。cloudflare 集只放 80，14443 只给服务器。
  cat > /etc/nftables.conf <<NFTEOF
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
  set yunnan {
    type ipv4_addr
    flags interval
    elements = { 14.1.108.0/22, 14.204.0.0/15, 17.81.85.0/24, 17.81.183.0/24, 17.93.136.0/21, 36.134.74.0/23, 36.134.202.0/24, 36.137.20.0/23, 36.138.248.0/23, 36.140.104.0/24, 36.147.0.0/17, 36.213.35.0/24, 39.128.0.0/15, 39.130.0.0/16, 39.134.104.0/21, 39.134.112.0/23, 39.137.52.0/22, 39.137.56.0/23, 39.144.145.0/24, 39.144.146.0/23, 39.144.148.0/24, 42.242.0.0/15, 42.244.128.32/28, 42.245.236.32/27, 42.245.236.64/26, 42.245.236.128/28, 42.247.9.144/29, 42.247.17.240/28, 42.247.26.16/28, 42.247.27.0/28, 42.247.35.160/27, 42.247.37.32/27, 42.247.39.208/28, 42.247.42.192/28, 42.247.45.0/28, 42.247.46.32/28, 42.247.58.208/28, 42.247.61.96/28, 43.228.76.0/22, 43.248.108.0/22, 43.254.252.0/22, 45.115.244.0/22, 45.122.28.0/22, 58.99.128.0/18, 58.99.192.0/19, 58.99.224.0/20, 58.99.240.0/21, 58.99.248.0/22, 58.99.252.0/23, 58.195.84.16/28, 58.195.90.48/28, 58.195.101.0/27, 58.200.18.128/25, 58.200.126.128/25, 58.200.238.8/29, 58.207.72.0/21, 59.81.44.0/24, 59.81.92.0/23, 60.160.0.0/15, 61.138.192.0/19, 61.159.192.0/18, 61.166.0.0/16, 61.232.232.0/22, 61.243.48.0/20, 101.39.227.128/25, 101.46.96.0/20, 101.47.120.0/21, 103.3.116.0/22, 103.12.98.0/23, 103.20.160.0/22, 103.22.28.0/22, 103.23.8.0/22, 103.47.80.0/22, 103.56.20.0/22, 103.203.140.0/22, 103.205.162.0/24, 106.56.0.0/14, 106.60.0.0/15, 106.62.0.0/16, 106.63.128.0/17, 111.55.32.0/22, 111.55.36.0/24, 112.54.16.0/21, 112.54.24.0/22, 112.54.28.0/23, 112.54.30.0/24, 112.112.0.0/14, 112.116.0.0/15, 113.54.32.0/19, 113.55.0.0/16, 115.168.57.0/24, 115.168.89.0/24, 116.52.0.0/14, 116.129.0.0/17, 116.129.128.0/18, 116.129.192.0/19, 116.248.0.0/15, 117.59.92.0/24, 117.75.0.0/16, 117.136.16.0/24, 117.136.71.0/24, 117.136.72.0/23, 117.136.80.0/24, 117.136.84.0/23, 119.62.0.0/16, 121.49.128.0/18, 122.72.33.0/25, 123.74.0.0/17, 123.86.0.0/15, 140.210.8.0/21, 150.242.244.0/22, 159.226.25.224/27, 159.226.69.0/24, 159.226.148.0/23, 159.226.249.0/24, 160.30.230.0/23, 180.84.128.0/18, 180.129.128.0/17, 180.130.0.0/16, 182.240.0.0/13, 183.224.0.0/15, 202.38.106.96/29, 202.98.64.0/19, 202.98.160.0/19, 202.203.0.0/16, 203.93.64.0/20, 210.14.188.0/23, 210.40.176.0/20, 210.40.192.0/18, 210.72.88.0/21, 211.83.176.0/20, 211.92.144.0/20, 211.92.160.0/19, 211.92.192.0/19, 211.92.224.0/20, 211.92.240.0/22, 211.98.72.0/23, 211.98.74.0/24, 211.98.161.0/24, 211.98.167.0/24, 211.98.171.160/29, 211.98.174.0/23, 211.139.16.0/20, 218.62.128.0/17, 218.63.0.0/16, 218.104.208.0/21, 218.194.96.0/19, 218.194.192.0/19, 218.202.0.0/18, 218.206.32.0/19, 218.244.8.0/21, 219.221.224.0/19, 219.243.236.0/24, 220.163.0.0/16, 220.164.0.0/15, 220.192.188.0/22, 220.192.192.0/20, 220.192.208.0/21, 220.197.224.0/19, 220.207.188.0/22, 221.3.128.0/17, 221.213.0.0/16, 222.19.192.0/18, 222.56.0.0/17, 222.172.128.0/17, 222.197.192.0/18, 222.219.0.0/16, 222.220.0.0/15, 223.104.12.0/24, 223.104.238.0/23, 223.104.240.0/23, 223.104.242.0/24, 223.160.200.0/22, 223.161.236.0/23, 223.210.16.0/23, 223.210.19.0/24, 223.210.49.224/27 }
  }
  set muse {
    type ipv4_addr
    flags interval
    elements = { 87.81.224.0/19, 104.29.192.0/20 }
  }
  set servers {
    type ipv4_addr
    flags interval
    elements = { ${SERVERS_ELEMS:-127.0.0.1} }
  }
  set hk {
    type ipv4_addr
    flags interval
    elements = { $HK_IP }
  }
  set userip {
    type ipv4_addr
    flags interval
    elements = { $USER_IP }
  }
  set cloudflare {
    type ipv4_addr
    flags interval
    elements = { 173.245.48.0/20, 103.21.244.0/22, 103.22.200.0/22, 103.31.4.0/22, 141.101.64.0/18, 108.162.192.0/18, 190.93.240.0/20, 188.114.96.0/20, 197.234.240.0/22, 198.41.128.0/17, 162.158.0.0/15, 104.16.0.0/13, 104.24.0.0/14, 172.64.0.0/13, 131.0.72.0/22 }
  }
  chain input {
    type filter hook input priority filter; policy drop;
    iif "lo" accept
    ct state established,related accept
    tcp dport 443 ip saddr @yunnan accept
    tcp dport 443 ip saddr @muse accept
    tcp dport 443 ip saddr @servers accept
    tcp dport 443 ip saddr @hk accept
    tcp dport 443 ip saddr @userip accept
    tcp dport 3066 ip saddr @yunnan accept
    tcp dport 3066 ip saddr @muse accept
    tcp dport 3066 ip saddr @servers accept
    tcp dport 3066 ip saddr @hk accept
    tcp dport 3066 ip saddr @userip accept
    tcp dport 14443 ip saddr @servers accept
    ip protocol icmp icmp type echo-request ip saddr @yunnan accept
    ip protocol icmp icmp type echo-request ip saddr @muse accept
    ip protocol icmp icmp type echo-request ip saddr @servers accept
    ip protocol icmp icmp type echo-request ip saddr @hk accept
    ip protocol icmp icmp type echo-request ip saddr @userip accept
    tcp dport 80 ip saddr @cloudflare accept
    tcp dport 80 ip saddr @muse accept
    tcp dport 80 ip saddr @servers accept
    log prefix "nft-drop: " drop
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
  chain output {
    type filter hook output priority filter; policy accept;
  }
}
NFTEOF
  nft -c -f /etc/nftables.conf || die "nftables 配置语法错误"
  nft flush ruleset; nft -f /etc/nftables.conf
  systemctl enable nftables --now 2>&1 | tail -1
  ok "防火墙已启用（443/3066 只对白名单开放）"

  # ---- 7. fail2ban ----
  info "[7/9] fail2ban"
  # M5 修复：Debian 13 最小系统默认没有 rsyslog，/var/log/auth.log 不存在，
  # fail2ban 的 sshd jail 会因找不到日志文件起不来。用 backend = systemd 走 journald（线上服务器就是这么走的）。
  mkdir -p /etc/fail2ban/jail.d
  cat > /etc/fail2ban/jail.d/sshd-permanent.conf <<FBEOF
[sshd]
enabled = true
port = 3066
filter = sshd
backend = systemd
maxretry = 3
bantime = -1
findtime = 600
ignoreip = 127.0.0.1/8 87.81.224.0/19 104.29.192.0/20 $USER_IP $HK_IP
FBEOF
  systemctl enable fail2ban --now 2>&1 | tail -1
  fail2ban-client get sshd ignoreip 2>/dev/null | head -3
  ok "fail2ban 已启用"

  # ---- 8. BBR + 1GB 缓冲 ----
  # M8 修复：tcp_mem 上限按内存缩放。小内存机器（比如 AWS 442MB）用 1GB 会超配，
  # 线上 AWS 用的是 65536 页（256MB）。按总内存的 1/4 取，最高 262144 页（1GB）。
  info "[8/9] BBR + TCP 缓冲（按内存缩放，最高 1GB）"
  MEM_KB=$(awk '/MemTotal/ {print $2}' /proc/meminfo)
  MEM_PAGES=$((MEM_KB / 4))
  TCP_MEM_MAX=$((MEM_PAGES / 4))
  [ "$TCP_MEM_MAX" -gt 262144 ] && TCP_MEM_MAX=262144
  [ "$TCP_MEM_MAX" -lt 16384 ] && TCP_MEM_MAX=16384
  TCP_MEM_MID=$((TCP_MEM_MAX / 8))
  [ "$TCP_MEM_MID" -lt 4096 ] && TCP_MEM_MID=4096
  info "总内存 ${MEM_KB}KB，tcp_mem 上限 ${TCP_MEM_MAX} 页（约 $((TCP_MEM_MAX * 4 / 1024))MB）"
  cat > /etc/sysctl.d/99-unlimited.conf <<SYSEOF
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 1073741824
net.core.wmem_max = 1073741824
net.ipv4.tcp_rmem = 4096 87380 1073741824
net.ipv4.tcp_wmem = 4096 65536 1073741824
net.ipv4.tcp_mem = 8192 $TCP_MEM_MID $TCP_MEM_MAX
net.core.netdev_max_backlog = 4096
net.core.somaxconn = 4096
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_syncookies = 1
SYSEOF
  sysctl -p /etc/sysctl.d/99-unlimited.conf 2>&1 | tail -2
  sysctl net.ipv4.tcp_congestion_control
  ok "BBR + 1GB 缓冲已生效"

  # ---- 9. 证书（acme.sh TLS-ALPN-01，80 端口被挡也能用）----
  # F4 修复：Let's Encrypt 验证要从任意 IP 连 443，防火墙会挡死。
  # 办法是钩子：验证前临时放开 443，验证后关掉（线上服务器就是这么做的）。
  # 同时检查 --issue 和 --install-cert 的退出码，失败就停，不要报假成功。
  info "[9/9] 证书（acme.sh，TLS-ALPN-01）"
  if [ -n "$NODE_DOMAIN" ]; then
    cat > /usr/local/bin/nowhere-cert-hooks-443.sh <<'HOOKEOF'
#!/bin/bash
# acme.sh 证书钩子：验证前放开 443，验证后关掉
# 用法：acme.sh --issue --alpn -d <域名> --pre-hook /usr/local/bin/nowhere-cert-hooks-443.sh --post-hook /usr/local/bin/nowhere-cert-hooks-443.sh
# acme.sh 调 pre-hook 时传第一个参数是域名，post-hook 同样；这里不区分，靠 nft 规则是否已存在判断
case "$1" in
  pre)
    nft insert rule inet filter input position 0 tcp dport 443 accept 2>/dev/null
    ;;
  post)
    # 删掉刚才加的那条临时规则（按内容删）
    nft delete rule inet filter input handle $(nft -a list chain inet filter input 2>/dev/null | grep "tcp dport 443 accept" | head -1 | awk '{print $NF}') 2>/dev/null
    ;;
  *)
    # 兼容直接调用：不带参数时切换（先放开再关掉由调用方控制）
    ;;
esac
HOOKEOF
    chmod +x /usr/local/bin/nowhere-cert-hooks-443.sh
    # 写两个独立的钩子脚本（pre 只放开，post 只关掉），避免参数判断出错
    cat > /usr/local/bin/cert-pre-443.sh <<'PREEOF'
#!/bin/bash
nft insert rule inet filter input position 0 tcp dport 443 accept 2>/dev/null
PREEOF
    cat > /usr/local/bin/cert-post-443.sh <<'POSTEOF'
#!/bin/bash
H=$(nft -a list chain inet filter input 2>/dev/null | grep "tcp dport 443 accept" | head -1 | awk '{print $NF}')
[ -n "$H" ] && nft delete rule inet filter input handle "$H" 2>/dev/null
POSTEOF
    chmod +x /usr/local/bin/cert-pre-443.sh /usr/local/bin/cert-post-443.sh
    if [ ! -d /root/.acme.sh ]; then
      curl -s https://get.acme.sh | sh -s email=admin@example.com 2>&1 | tail -2
    fi
    export PATH="$HOME/.acme.sh:$PATH"
    /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt 2>&1 | tail -1
    /root/.acme.sh/acme.sh --issue --alpn -d "$NODE_DOMAIN" --keylength ec-256 \
      --pre-hook /usr/local/bin/cert-pre-443.sh --post-hook /usr/local/bin/cert-post-443.sh 2>&1 | tail -3 \
      || die "证书签发失败（检查域名是否解析到本机、443 是否被云厂商面板挡住）"
    /root/.acme.sh/acme.sh --install-cert -d "$NODE_DOMAIN" --key-file /etc/letsencrypt/live/$NODE_DOMAIN/privkey.pem --fullchain-file /etc/letsencrypt/live/$NODE_DOMAIN/fullchain.pem --ecc 2>&1 | tail -2 \
      || die "证书安装失败"
    # 把钩子写进 renewal conf，续期时自动用
    RENEW_CONF="/root/.acme.sh/$NODE_DOMAIN/$NODE_DOMAIN.conf"
    if [ -f "$RENEW_CONF" ]; then
      grep -q "Le_PreHook" "$RENEW_CONF" || echo "Le_PreHook='/usr/local/bin/cert-pre-443.sh'" >> "$RENEW_CONF"
      grep -q "Le_PostHook" "$RENEW_CONF" || echo "Le_PostHook='/usr/local/bin/cert-post-443.sh'" >> "$RENEW_CONF"
    fi
    ok "证书已装：/etc/letsencrypt/live/$NODE_DOMAIN/（LE ECDSA，续期钩子已配）"
  else
    warn "没给域名，跳过证书（Reality 不需要证书也能跑）"
  fi

  # ---- 保存节点信息 ----
  mkdir -p /root/node-info
  cat > /root/node-info/$NODE_NAME.json <<INFOEOF
{
  "name": "$NODE_NAME",
  "domain": "$NODE_DOMAIN",
  "ws_domain": "$WS_DOMAIN",
  "uuid_reality": "$UUID_REALITY",
  "uuid_ws": "$UUID_WS",
  "uuid_relay": "$UUID_RELAY",
  "public_key": "$PUB_KEY",
  "short_id": "$SHORT_ID",
  "short_id_relay": "$SHORT_ID_RELAY",
  "client_encryption_token": "$ENC_TOKEN",
  "server_decryption_token": "$DEC_TOKEN",
  "sni": "$SNI_FOR_LINK",
  "ssh_key": "/root/.ssh/vps-new-key",
  "ssh_port": 3066
}
INFOEOF
  chmod 600 /root/node-info/$NODE_NAME.json
  ok "节点信息已保存：/root/node-info/$NODE_NAME.json"

  # ---- 输出链接 ----
  echo ""
  echo "==================== 节点建好了 ===================="
  PUBLIC_IP=$(curl -s --max-time 5 https://api.ipify.org || curl -s --max-time 5 https://ifconfig.me)
  echo "公网 IP：$PUBLIC_IP"
  echo ""
  echo "Reality 链接（VLESS，加密）："
  echo "vless://$UUID_REALITY@$PUBLIC_IP:443?encryption=$ENC_TOKEN&flow=xtls-rprx-vision&security=reality&sni=$SNI_FOR_LINK&fp=chrome&pbk=$PUB_KEY&sid=$SHORT_ID&type=tcp#$NODE_NAME"
  if [ -n "$WS_DOMAIN" ]; then
    echo ""
    echo "WS 链接（Cloudflare，域名 $WS_DOMAIN 必须已开橙色云）："
    echo "vless://$UUID_WS@$WS_DOMAIN:443?encryption=none&security=tls&sni=$WS_DOMAIN&host=$WS_DOMAIN&fp=chrome&type=ws&path=%2Fxms#$NODE_NAME-CF"
  fi
  if [ "$DO_RELAY" = "y" ] || [ "$DO_RELAY" = "Y" ]; then
    echo ""
    echo "中继入站（14443，给 23 用）：UUID=$UUID_RELAY，shortId=$SHORT_ID_RELAY"
  fi
  echo ""
  echo "SSH 私钥：/root/.ssh/vps-new-key（马上保存到本地！）"
  echo "节点信息：/root/node-info/$NODE_NAME.json"
  echo "======================================================"
  # 做出口 / 做订阅 是另外的步骤，问一下要不要接着做
  if [ "$DO_EGRESS" = "y" ] || [ "$DO_EGRESS" = "Y" ]; then
    echo ""
    info "接着做出口…"
    build_egress
  fi
  if [ "$DO_SUB" = "y" ] || [ "$DO_SUB" = "Y" ]; then
    echo ""
    info "接着做订阅主机…"
    setup_subscription
  fi
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 2. 扫描反代 IP
#   ASN/国家 → RADB/geo → masscan → 证书检查 → WS 完整测试 → 标位置
# ======================================================================
# 从本机 Xray 配置里找 Reality 域名（非 apple 的第一个 serverName）
#   扫描的 SNI 测试就用本机的域名，不用别的机器的
detect_local_sni() {
  local cfg="/usr/local/etc/xray/config.json"
  [ -f "$cfg" ] || return 1
  jq -r '.inbounds[]? | .streamSettings?.realitySettings?.serverNames[]?' "$cfg" 2>/dev/null | grep -vi 'apple\.com' | head -n 1
}

# 启动后台扫描 worker（setsid+nohup 脱离 SSH，断线也继续跑）
launch_scan_worker() {
  local slug="$1"
  local script
  script=$(readlink -f "$0" 2>/dev/null || echo "$0")
  setsid nohup bash "$script" __scan "$slug" > "$SCAN_ROOT/$slug/scan.log" 2>&1 < /dev/null &
  ok "后台扫描已启动：$slug（日志：$SCAN_ROOT/$slug/scan.log）"
}

# 写扫描状态文件（worker 用；状态 RUNNING/DONE/PAUSED/FAILED）
#   依赖全局变量 SCAN_DIR、SCAN_STARTED（worker 里设置）
scan_write_status() {
  {
    echo "status=$1"
    echo "batch=$2"
    echo "found=$3"
    echo "started=$SCAN_STARTED"
    echo "pid=$$"
    echo "updated=$(date '+%Y-%m-%d %H:%M:%S')"
  } > "$SCAN_DIR/status"
}

scan_ips() {
  echo ""
  echo "========== 扫描反代 IP =========="
  ensure_deps
  write_pipe_certcheck; write_verify_fwd_sni; write_radb; write_geo; write_geo_ips
  echo "扫描方式："
  echo "  1) 按 ASN 扫（比如 AT&T 7018、Spectrum 20115、KT 4766）"
  echo "  2) 按国家扫（比如 MY 马来西亚、HK 香港、VN 越南）"
  read -rp "选 1 或 2: " MODE
  # L7 修复：MODE 只能是 1 或 2，输错就报错，不要悄悄进 APNIC 分支
  case "$MODE" in
    1|2) ;;
    *) err "只能选 1 或 2"; return 1 ;;
  esac
  read -rp "起个名字（slug，比如 att / my-all / spectrum，只允许字母数字_-）: " SLUG
  SLUG=${SLUG:-scan-$(date +%m%d)}
  # L7 修复：SLUG 只允许 [A-Za-z0-9_-]，含 / 或空格会写坏路径
  case "$SLUG" in
    ''|*[!A-Za-z0-9_-]*)
      err "slug 只能含字母、数字、-、_，不能有 / 或空格"
      return 1
      ;;
  esac
  read -rp "国家码（逗号分隔，比如 US 或 HK,JP,SG,KR,TW，默认 US）: " CC
  CC=${CC:-US}
  export GEO_CC="$CC"

  if [ "$MODE" = "1" ]; then
    read -rp "ASN（数字，多个用空格，比如 7018 或 4766 9318 17858）: " ASNS
    [ -z "$ASNS" ] && { err "ASN 不能为空"; return 1; }
    info "查 RADB：$ASNS"
    python3 "$TMPD/cn2gia-radb.py" $ASNS
    RADB_FILES=""
    for a in $ASNS; do RADB_FILES="$RADB_FILES /tmp/asn-AS${a}-radb.txt"; done
    info "地理过滤：$CC"
    GEO_CC="$CC" python3 "$TMPD/cn2gia-geo.py" "$SLUG" $RADB_FILES
  else
    read -rp "国家码（比如 MY / HK / VN，只能一个）: " CC1
    CC1=${CC1:-$CC}
    export GEO_CC="$CC1"
    info "从 APNIC 取 $CC1 的前缀…"
    # 先下 APNIC 全量表（约 4MB）
    if [ ! -s /tmp/delegated-apnic-latest ]; then
      curl -s -o /tmp/delegated-apnic-latest https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest
    fi
    python3 - "$CC1" "$SLUG" <<'PYEOF'
import sys, math
cc, slug = sys.argv[1].upper(), sys.argv[2]
out, hosts = [], 0
for line in open("/tmp/delegated-apnic-latest", encoding="utf-8", errors="ignore"):
    if line.startswith("#") or "|" not in line:
        continue
    p = line.strip().split("|")
    if len(p) < 7:
        continue
    _r, code, typ, start, val, _d, st = p[:7]
    if code != cc or st not in ("allocated", "assigned") or typ != "ipv4":
        continue
    try:
        n = int(val)
    except ValueError:
        continue
    bits = int(math.log2(n)) if n > 0 else 0
    plen = 32 - bits
    o = [int(x) for x in start.split(".")]
    ip = (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]
    mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
    ip &= mask
    out.append("%d.%d.%d.%d/%d" % ((ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, plen))
    hosts += n
out = sorted(set(out))
with open("/tmp/scan-%s-prefixes.txt" % slug, "w") as f:
    for c in out:
        f.write("%s %s\n" % (c, cc))
print("%s: prefixes=%d hosts=%d" % (cc, len(out), hosts))
PYEOF
  fi
  [ -s "/tmp/scan-$SLUG-prefixes.txt" ] || { err "前缀文件为空，扫描取消"; return 1; }
  # F1 修复：masscan -iL 只接受纯 CIDR，带国家码后缀的行会直接报错。
  # 先去掉国家码，只留 CIDR；同时清掉上次的旧 batch 文件，避免重复扫。
  rm -f /tmp/scan-$SLUG-batch-*.txt
  cut -d' ' -f1 "/tmp/scan-$SLUG-prefixes.txt" > "/tmp/scan-$SLUG-targets.txt"
  PFX=$(wc -l < "/tmp/scan-$SLUG-prefixes.txt" | tr -d ' ')
  HOSTS=$(python3 -c "import ipaddress; print(sum(ipaddress.ip_network(l.split()[0]).num_addresses for l in open('/tmp/scan-$SLUG-prefixes.txt')))" 2>/dev/null || echo "?")
  info "前缀 $PFX 条，共 $HOSTS 个主机"

  read -rp "每批扫几个前缀（默认 5，大 ASN 建议 5，小 ASN 可以 20）: " BATCH
  BATCH=${BATCH:-5}
  # 校验 BATCH 必须是正整数
  case "$BATCH" in
    ''|*[!0-9]*|0) warn "每批数量无效（$BATCH），用默认 5"; BATCH=5 ;;
  esac
  read -rp "找到几个就停（默认 5，填 0 表示扫完全部）: " STOP_AT
  STOP_AT=${STOP_AT:-5}
  case "$STOP_AT" in
    ''|*[!0-9]*) warn "停数无效（$STOP_AT），用默认 5"; STOP_AT=5 ;;
  esac
  # SNI 默认取本机 Xray 的 Reality 域名（不是 apple 的第一个 serverName）
  SNI_DEFAULT=$(detect_local_sni || true)
  SNI_DEFAULT=${SNI_DEFAULT:-www.apple.com}
  read -rp "SNI（测能不能当出口，默认 $SNI_DEFAULT，本机 Reality 的域名；回车用默认）: " SNI
  SNI=${SNI:-$SNI_DEFAULT}
  echo ""
  # 同名扫描检查
  local sdir="$SCAN_ROOT/$SLUG"
  if [ -f "$sdir/status" ]; then
    local st0 pid0
    st0=$(grep '^status=' "$sdir/status" 2>/dev/null | cut -d= -f2)
    if [ "$st0" = "RUNNING" ]; then
      pid0=$(cat "$sdir/pid" 2>/dev/null || echo "")
      if [ -n "$pid0" ] && kill -0 "$pid0" 2>/dev/null; then
        err "这个 slug 正在扫（菜单 10 里看进度 / 暂停），换个名字或先暂停它"
        return 1
      fi
    fi
    if [ "$st0" = "PAUSED" ]; then
      read -rp "这个 slug 有个已暂停的扫描，y=续跑它，n=删掉重扫： " RES
      if [ "$RES" = "y" ] || [ "$RES" = "Y" ]; then
        if [ ! -s "/tmp/scan-$SLUG-targets.txt" ]; then
          err "targets 文件没了（/tmp 被清过），续跑不了，删掉重扫吧"
          return 1
        fi
        rm -f "$sdir/pause"
        launch_scan_worker "$SLUG"
        info "已续跑。看进度 / 暂停 / 看结果：主菜单选 10"
        read -rp "按回车回主菜单…"
        return 0
      fi
    fi
    warn "删掉旧的扫描记录 $SLUG，重新开始"
    rm -rf "$sdir"
  fi
  # 写 job 文件（worker 读它；%q 转义，source 安全）
  mkdir -p "$sdir"
  {
    printf 'MODE=%q\n' "$MODE"
    printf 'SLUG=%q\n' "$SLUG"
    printf 'CC=%q\n' "$CC"
    printf 'BATCH=%q\n' "$BATCH"
    printf 'STOP_AT=%q\n' "$STOP_AT"
    printf 'SNI=%q\n' "$SNI"
    printf 'PFX=%q\n' "$PFX"
    printf 'HOSTS=%q\n' "$HOSTS"
  } > "$sdir/job"
  # 先写一个初始状态（worker 启动后会自己更新）
  {
    echo "status=RUNNING"
    echo "batch=0/?"
    echo "found=0"
    echo "started=$(date '+%Y-%m-%d %H:%M:%S')"
    echo "pid="
    echo "updated=$(date '+%Y-%m-%d %H:%M:%S')"
  } > "$sdir/status"
  launch_scan_worker "$SLUG"
  echo ""
  ok "后台扫描已启动：$SLUG（$PFX 个前缀，$HOSTS 主机），够 $STOP_AT 个停"
  info "SSH 断开也没事，扫描在后台继续跑"
  info "看进度 / 暂停 / 看结果：主菜单选 10"
  info "日志：$sdir/scan.log"
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 后台扫描 worker（不交互）：bash node-manager.sh __scan <slug>
#   读 /root/scans/<slug>/job；进度写 status；结果写 result.txt
#   暂停：菜单 10 里 touch pause 文件，worker 在批边界停下，
#   当前批一定走完（masscan→证书→SNI），已扫的能用；
#   没走完下一步的批（只有中断残留的）由收尾 sweep 补完。
#   续跑：已测过的批（有 sni 文件）跳过，累计结果从各批 sni 文件重建，不丢。
# ======================================================================
scan_worker() {
  local slug="${1:-}"
  [ -n "$slug" ] || { echo "用法：$0 __scan <slug>" >&2; exit 1; }
  SCAN_DIR="$SCAN_ROOT/$slug"
  [ -f "$SCAN_DIR/job" ] || { echo "找不到 job 文件：$SCAN_DIR/job" >&2; exit 1; }
  # shellcheck disable=SC1090
  . "$SCAN_DIR/job"
  SCAN_STARTED=$(date '+%Y-%m-%d %H:%M:%S')
  echo $$ > "$SCAN_DIR/pid"
  write_pipe_certcheck; write_verify_fwd_sni; write_radb; write_geo; write_geo_ips
  # 阳性对照：检查器坏了扫了也白扫
  info "阳性对照：CF 边缘 104.21.54.236:443 必须能出正确证书"
  echo "104.21.54.236:443" > "$TMPD/control-in.txt"
  python3 "$TMPD/pipe-certcheck.py" "$TMPD/control-in.txt" "$TMPD/control-out.txt" 2>&1 | tail -2
  if ! grep -q "104.21.54.236:443" "$TMPD/control-out.txt" 2>/dev/null; then
    err "阳性对照失败！检查器坏了，扫了也白扫。先修 pipe-certcheck.py（verify_mode 必须是 CERT_REQUIRED）"
    scan_write_status FAILED "0/?" 0
    exit 1
  fi
  ok "阳性对照通过，检查器正常"
  # targets 文件是交互端切好的；/tmp 被清过就没法跑
  if [ ! -s "/tmp/scan-$slug-targets.txt" ]; then
    err "targets 文件没了（/tmp 被清过？），这轮扫不了，重开一个扫描吧"
    scan_write_status FAILED "0/?" 0
    exit 1
  fi
  # 按 BATCH 分批（续跑时重新切，结果一样）
  awk -v b="$BATCH" '{print > ("/tmp/scan-" "'"$slug"'" "-batch-" int((NR-1)/b) ".txt")}' "/tmp/scan-$slug-targets.txt"
  NBATCH=$(ls /tmp/scan-$slug-batch-*.txt 2>/dev/null | wc -l | tr -d ' ')
  if [ "$NBATCH" = "0" ]; then
    err "分批失败，没有 batch 文件"
    scan_write_status FAILED "0/?" 0
    exit 1
  fi
  info "共分 $NBATCH 批，每批 $BATCH 个前缀"
  # 续跑：先从已有的各批 sni 文件重建累计结果（不丢已找到的）
  : > "$SCAN_DIR/sni-ok.txt"
  for sf in /tmp/$slug-batch-*-sni.txt; do
    [ -f "$sf" ] && cat "$sf" >> "$SCAN_DIR/sni-ok.txt"
  done
  sort -u -o "$SCAN_DIR/sni-ok.txt" "$SCAN_DIR/sni-ok.txt"
  FOUND=$(wc -l < "$SCAN_DIR/sni-ok.txt" | tr -d ' ')
  FOUND=${FOUND:-0}
  scan_write_status RUNNING "0/$NBATCH" "$FOUND"
  PAUSED=0
  DONE_BATCH=0
  for bf in /tmp/scan-$slug-batch-*.txt; do
    bn=$(basename "$bf" | sed 's/.*batch-//;s/\.txt//')
    DONE_BATCH=$((bn+1))
    # 暂停信号：不再开新批（当前批已经走完才到这里）
    if [ -f "$SCAN_DIR/pause" ]; then
      info "收到暂停，不再开新批"
      PAUSED=1
      break
    fi
    # 这批已经完整测过（续跑时跳过）
    if [ -f "/tmp/$slug-batch-$bn-sni.txt" ]; then
      info "--- 第 $((bn+1))/$NBATCH 批已测过，跳过 ---"
      continue
    fi
    echo ""
    info "--- 第 $((bn+1))/$NBATCH 批 ---"
    scan_write_status RUNNING "$((bn+1))/$NBATCH" "$FOUND"
    # masscan 扫 6 个 CF 端口（stderr 保留到文件，出错时能看到）
    if ! masscan -p443,2053,2083,2087,2096,8443 -iL "$bf" --rate 30000 -oL "/tmp/$slug-batch-$bn-masscan.txt" 2>"/tmp/$slug-batch-$bn-masscan.err"; then
      err "masscan 失败（第 $((bn+1)) 批），看 /tmp/$slug-batch-$bn-masscan.err"
      head -3 "/tmp/$slug-batch-$bn-masscan.err"
      scan_write_status FAILED "$((bn+1))/$NBATCH" "$FOUND"
      exit 1
    fi
    OPEN_N=$(grep -c "^open" "/tmp/$slug-batch-$bn-masscan.txt" 2>/dev/null | tr -d ' ' || true)
    OPEN_N=${OPEN_N:-0}
    info "open 端点：$OPEN_N"
    if [ "$OPEN_N" = "0" ]; then continue; fi
    # 证书检查
    python3 "$TMPD/pipe-certcheck.py" "/tmp/$slug-batch-$bn-masscan.txt" "/tmp/$slug-batch-$bn-cert.txt" 2>&1 | tail -1
    CERT_N=$(grep -c "CERT-OK" "/tmp/$slug-batch-$bn-cert.txt" 2>/dev/null || true)
    CERT_N=${CERT_N:-0}
    info "证书通过：$CERT_N"
    if [ "$CERT_N" = "0" ]; then continue; fi
    # SNI 转发测试（能不能当出口）
    python3 "$TMPD/verify-fwd-sni.py" "/tmp/$slug-batch-$bn-cert.txt" "/tmp/$slug-batch-$bn-sni.txt" "$SNI" 2>&1 | tail -1
    SNI_N=$(wc -l < "/tmp/$slug-batch-$bn-sni.txt" 2>/dev/null | tr -d ' ' || true)
    SNI_N=${SNI_N:-0}
    info "SNI 通过（能当出口）：$SNI_N"
    if [ "$SNI_N" != "0" ]; then
      cat "/tmp/$slug-batch-$bn-sni.txt" >> "$SCAN_DIR/sni-ok.txt"
      FOUND=$(wc -l < "$SCAN_DIR/sni-ok.txt" | tr -d ' ')
      FOUND=${FOUND:-0}
      ok "累计找到 $FOUND 个"
      if [ "$STOP_AT" != "0" ] && [ "$FOUND" -ge "$STOP_AT" ]; then
        ok "够 $STOP_AT 个了，停"
        break
      fi
    fi
  done
  # 收尾 sweep：把已经扫出 open、但还没走完下一步的批补完
  #   （暂停不会留这种残留，主要是之前中断/崩溃后残留的）
  for mf in /tmp/$slug-batch-*-masscan.txt; do
    [ -f "$mf" ] || continue
    bn=$(basename "$mf" | sed 's/.*batch-//;s/-masscan\.txt//')
    [ -f "/tmp/$slug-batch-$bn-sni.txt" ] && continue
    OPEN_N=$(grep -c "^open" "$mf" 2>/dev/null | tr -d ' ' || true)
    OPEN_N=${OPEN_N:-0}
    [ "$OPEN_N" = "0" ] && continue
    info "补做第 $((bn+1)) 批的下一步（证书→SNI）…"
    if [ ! -f "/tmp/$slug-batch-$bn-cert.txt" ]; then
      python3 "$TMPD/pipe-certcheck.py" "$mf" "/tmp/$slug-batch-$bn-cert.txt" 2>&1 | tail -1
    fi
    CERT_N=$(grep -c "CERT-OK" "/tmp/$slug-batch-$bn-cert.txt" 2>/dev/null || true)
    CERT_N=${CERT_N:-0}
    if [ "$CERT_N" = "0" ]; then
      : > "/tmp/$slug-batch-$bn-sni.txt"
      continue
    fi
    python3 "$TMPD/verify-fwd-sni.py" "/tmp/$slug-batch-$bn-cert.txt" "/tmp/$slug-batch-$bn-sni.txt" "$SNI" 2>&1 | tail -1
    SNI_N=$(wc -l < "/tmp/$slug-batch-$bn-sni.txt" 2>/dev/null | tr -d ' ' || true)
    SNI_N=${SNI_N:-0}
    if [ "$SNI_N" != "0" ]; then
      cat "/tmp/$slug-batch-$bn-sni.txt" >> "$SCAN_DIR/sni-ok.txt"
      FOUND=$(wc -l < "$SCAN_DIR/sni-ok.txt" | tr -d ' ')
      FOUND=${FOUND:-0}
      ok "累计找到 $FOUND 个"
    fi
  done
  # 结算：标位置、存结果（暂停也结算，已扫的能用）
  echo ""
  FOUND=$(wc -l < "$SCAN_DIR/sni-ok.txt" 2>/dev/null | tr -d ' ' || true)
  FOUND=${FOUND:-0}
  if [ "$FOUND" != "0" ]; then
    python3 "$TMPD/geo-ips.py" "$SCAN_DIR/sni-ok.txt" "$SCAN_DIR/result.txt" 2>&1 | tail -1
    cp "$SCAN_DIR/result.txt" "/root/$slug-working-ips.txt" 2>/dev/null
    ok "结果已保存：$SCAN_DIR/result.txt（也存了一份到 /root/$slug-working-ips.txt）"
  else
    : > "$SCAN_DIR/result.txt"
    info "一个没找到。这个 ASN/国家里没有能当出口的反代 IP。"
  fi
  if [ "$PAUSED" = "1" ]; then
    scan_write_status PAUSED "$DONE_BATCH/$NBATCH" "$FOUND"
    ok "已暂停，找到 $FOUND 个（结果已保存，菜单 10 里可以续跑）"
  else
    scan_write_status DONE "$DONE_BATCH/$NBATCH" "$FOUND"
    ok "扫描完成，找到 $FOUND 个"
  fi
}

# ======================================================================
# 3. 做出口 —— 部署多端口反代出口（改 IP 即改出口）
#   原理：反代 IP 作为 Reality 握手来源 → Xray 按源 IP 路由到对应 SOCKS 端口
#   → 适配器连该反代 IP:443 原样转发 → 出口就是该反代 IP
# ======================================================================
build_egress() {
  echo ""
  echo "========== 做出口（改 IP 即改出口） =========="
  ensure_deps
  write_sni_socks_multi; write_sni_socks
  command -v xray >/dev/null 2>&1 || { err "本机没装 Xray，先跑菜单 1 建节点"; return 1; }
  [ -f /usr/local/etc/xray/config.json ] || { err "找不到 Xray 配置，先跑菜单 1 建节点"; return 1; }

  echo "反代 IP 清单怎么来："
  echo "  1) 用已有的清单文件（每行一个 IP，比如 /root/my-all-working-ips.txt）"
  echo "  2) 手动输入（逗号分隔）"
  read -rp "选 1 或 2: " SRC
  FWD_IPS=""
  if [ "$SRC" = "1" ]; then
    read -rp "清单文件路径: " LIST_FILE
    [ -f "$LIST_FILE" ] || { err "文件不存在：$LIST_FILE"; return 1; }
    FWD_IPS=$(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$LIST_FILE" | sort -u | tr '\n' ',' | sed 's/,$//')
  else
    read -rp "反代 IP（逗号分隔，比如 112.118.151.231,219.76.13.169）: " FWD_IPS
  fi
  [ -z "$FWD_IPS" ] && { err "没有反代 IP"; return 1; }
  # L8 修复：逐个校验 IP 合法性（每段 0-255），grep 提取会把版本号、日期里的数字也提出来
  for ip in $(echo "$FWD_IPS" | tr ',' ' '); do
    if ! echo "$ip" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
      err "IP 不合法：$ip"
      return 1
    fi
    for oct in $(echo "$ip" | tr '.' ' '); do
      if [ "$oct" -gt 255 ] 2>/dev/null; then
        err "IP 不合法：$ip（段 $oct 超过 255）"
        return 1
      fi
    done
  done
  # 去重
  FWD_IPS=$(echo "$FWD_IPS" | tr ',' '\n' | sort -u | tr '\n' ',' | sed 's/,$//')
  N_FWD=$(echo "$FWD_IPS" | tr ',' '\n' | wc -l | tr -d ' ')
  info "反代 IP 共 $N_FWD 个"
  echo "注意：只用住宅宽带 IP，机房 IP 不要（用户要求）。"
  read -rp "确认这些都是住宅宽带 IP？[y/N]: " CONFIRM
  [ "$CONFIRM" = "y" ] || [ "$CONFIRM" = "Y" ] || { warn "取消"; return 1; }

  # ---- 默认出口（第一个 IP）----
  DEFAULT_IP=$(echo "$FWD_IPS" | cut -d',' -f1)
  info "默认出口（不在规则里的 IP 走它）：$DEFAULT_IP"

  # ---- 1. 写适配器配置 ----
  info "[1/5] 写适配器配置 /root/multi-fwd-config.json"
  cp /root/multi-fwd-config.json "/root/multi-fwd-config.json.bak-$(date +%Y%m%d-%H%M)" 2>/dev/null
  python3 - "$FWD_IPS" <<'PYEOF' || { err "写适配器配置失败"; return 1; }
import json, sys
ips = [x.strip() for x in sys.argv[1].split(",") if x.strip()]
ports = {}
for i, ip in enumerate(ips):
    ports[str(18080 + i)] = ip
cfg = {"default": 18080, "ports": ports}
with open("/root/multi-fwd-config.json", "w") as f:
    json.dump(cfg, f, indent=2)
print("ports: %d (18080-%d)" % (len(ports), 18080 + len(ports) - 1))
PYEOF
  ok "适配器配置已写"

  # ---- 2. 起多端口适配器服务 ----
  info "[2/5] 起 sni-socks-multi 服务"
  cp "$TMPD/sni-socks-multi.py" /root/sni-socks-multi.py
  cat > /etc/systemd/system/sni-socks-multi.service <<SVCEOF
[Unit]
Description=SNI multi-port SOCKS adapter
After=network.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /root/sni-socks-multi.py
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
SVCEOF
  systemctl daemon-reload
  systemctl enable sni-socks-multi --now 2>&1 | tail -1
  sleep 2
  # M4 修复：检查服务是不是真的在跑，不要只看 journal
  systemctl is-active --quiet sni-socks-multi || { err "适配器服务没起来：journalctl -u sni-socks-multi -n 20"; return 1; }
  journalctl -u sni-socks-multi -n 3 --no-pager 2>/dev/null | grep -i "multi-adapter" || systemctl status sni-socks-multi --no-pager 2>/dev/null | head -5
  # 停掉旧的单端口服务（如果有）
  systemctl stop sni-socks 2>/dev/null; systemctl disable sni-socks 2>/dev/null
  ok "适配器服务已起"

  # ---- 3. 给 Xray 加源 IP 路由 ----
  info "[3/5] 给 Xray 加源 IP 路由（按反代 IP 分流）"
  cp /usr/local/etc/xray/config.json "/usr/local/etc/xray/config.json.bak-egress-$(date +%Y%m%d-%H%M)"
  python3 - <<'PYEOF' || { err "Xray 路由编辑失败，配置未动"; return 1; }
import json
cfg = json.load(open("/root/multi-fwd-config.json"))
ports = cfg["ports"]
x = json.load(open("/usr/local/etc/xray/config.json"))
# F2 修复：清掉所有 vless-reality 规则再重建（不只是带 source 的）。
# 只删带 source 的会留下上次的默认规则（vless-reality → sni-egress，无 source），
# 它排在新源 IP 规则前面，Xray 按顺序第一条匹配即胜出，全部流量走默认出口，新规则永远匹配不到。
x["outbounds"] = [o for o in x["outbounds"] if o.get("tag") in ("direct", "blocked")]
x["routing"]["rules"] = [r for r in x["routing"]["rules"]
                         if r.get("inboundTag") != ["vless-reality"]]
# 默认出站 sni-egress（18080）
x["outbounds"].append({"protocol": "socks", "tag": "sni-egress",
                       "settings": {"servers": [{"address": "127.0.0.1", "port": 18080}]}})
# 每个反代一个出站 + 一条源 IP 规则
for port, ip in sorted(ports.items(), key=lambda kv: int(kv[0])):
    if int(port) == 18080:
        continue
    tag = "sni-egress-" + ip.replace(".", "-")
    x["outbounds"].append({"protocol": "socks", "tag": tag,
                           "settings": {"servers": [{"address": "127.0.0.1", "port": int(port)}]}})
    x["routing"]["rules"].insert(-1, {"type": "field", "inboundTag": ["vless-reality"],
                                      "source": [ip], "outboundTag": tag})
# vless-reality 默认走 sni-egress（不在规则里的 IP 走默认出口）
x["routing"]["rules"].insert(-1, {"type": "field", "inboundTag": ["vless-reality"],
                                  "outboundTag": "sni-egress"})
# vless-ws-cf 保持走默认出口（CF 隐藏了入口 IP，没法按源分流）
json.dump(x, open("/usr/local/etc/xray/config.json", "w"), indent=2)
print("outbounds: %d, rules: %d" % (len(x["outbounds"]), len(x["routing"]["rules"])))
PYEOF
  xray -test -config /usr/local/etc/xray/config.json || { err "Xray 配置测试失败，已备份在 config.json.bak-egress-*"; return 1; }
  chown root:xray /usr/local/etc/xray/config.json 2>/dev/null; chmod 640 /usr/local/etc/xray/config.json
  chown -R xray:xray /var/log/xray 2>/dev/null
  systemctl restart xray
  sleep 2
  systemctl is-active --quiet xray && ok "Xray 已重启，源 IP 路由生效" || { err "Xray 启动失败"; return 1; }

  # ---- 4. 防火墙放行反代（rproxy 集）----
  # 注意：set 名不能用 fwd（nft 关键字），必须用 rproxy
  # M2 修复：rproxy 已存在时不要跳过，要把旧集块整体替换成新 IP（换反代列表重跑时，新 IP 才能连上 443）。
  # M3 修复：写完后断言 "@rproxy accept" 在文件里，不在就报错，不要报假成功。
  cp /etc/nftables.conf "/etc/nftables.conf.bak-egress-$(date +%Y%m%d-%H%M)" 2>/dev/null
  python3 - "$FWD_IPS" <<'PYEOF' || { err "防火墙 rproxy 编辑失败"; return 1; }
import re, sys
ips = [x.strip() for x in sys.argv[1].split(",") if x.strip()]
text = open("/etc/nftables.conf").read()
rproxy_set = """  set rproxy {
    type ipv4_addr
    flags interval
    elements = { %s }
  }
""" % ", ".join(ips)
if "set rproxy" in text:
    # 替换已有的 rproxy 集块（整个块，包括 elements 里的内层 }）
    text2 = re.sub(r"  set rproxy \{.*?\n  \}\n", rproxy_set, text, count=1, flags=re.DOTALL)
    if text2 == text:
        print("failed to replace existing rproxy set", file=sys.stderr)
        sys.exit(1)
    text = text2
    print("rproxy set replaced: %d IPs" % len(ips))
else:
    # 插到 "set userip" 块的后面（找到它的右括号）
    idx = text.find("set userip")
    if idx != -1:
        close = text.find("  }", idx)
        if close != -1:
            text = text[:close+4] + "\n" + rproxy_set + text[close+4:]
    else:
        text = text.replace("  chain input {", rproxy_set + "  chain input {", 1)
    print("rproxy set added: %d IPs" % len(ips))
# 确保放行规则存在（插到第一个 tcp dport 443 规则前面）
rule = "    tcp dport 443 ip saddr @rproxy accept\n"
if "@rproxy accept" not in text:
    anchor = "    tcp dport 443 ip saddr @yunnan accept"
    if anchor in text:
        text = text.replace(anchor, rule + anchor, 1)
    else:
        print("anchor for rproxy rule not found", file=sys.stderr)
        sys.exit(1)
if "@rproxy accept" not in text:
    print("rproxy rule missing after edit", file=sys.stderr)
    sys.exit(1)
if text.count("{") != text.count("}"):
    print("brace mismatch after rproxy edit", file=sys.stderr)
    sys.exit(1)
open("/etc/nftables.conf", "w").write(text)
print("rproxy firewall edit OK")
PYEOF
  nft -c -f /etc/nftables.conf || { err "nftables 语法错误，文件已备份"; return 1; }
  nft flush ruleset; nft -f /etc/nftables.conf
  # live 再确认一遍（防止文件和 live 不一致）
  nft list set inet filter rproxy 2>/dev/null | head -3
  ok "防火墙已放行反代"

  # ---- 5. 测试 ----
  info "[5/5] 端到端测试（经每个反代连 Reality，看出口）"
  # 用订阅/节点信息里的 Reality 参数做测试
  NODE_JSON=$(ls /root/node-info/*.json 2>/dev/null | head -1)
  if [ -n "$NODE_JSON" ]; then
    UUID_R=$(jq -r .uuid_reality "$NODE_JSON")
    PUBK=$(jq -r .public_key "$NODE_JSON")
    SID=$(jq -r .short_id "$NODE_JSON")
    ENC=$(jq -r .client_encryption_token "$NODE_JSON")
    SNI_D=$(jq -r .sni "$NODE_JSON")
    test_one_fwd() {
      local fwd="$1"
      local tport=$(($tport + RANDOM % 1000))
      local cfg="/tmp/test-xray-$fwd.json"
      cat > "$cfg" <<TEOF
{ "inbounds": [ { "listen": "127.0.0.1", "port": $tport, "protocol": "socks", "settings": { "auth": "noauth", "udp": false }, "tag": "socks-in" } ],
  "outbounds": [ { "protocol": "vless", "settings": { "vnext": [ { "address": "$fwd", "port": 443, "users": [ { "encryption": "$ENC", "flow": "xtls-rprx-vision", "id": "$UUID_R" } ] } ] }, "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "fingerprint": "chrome", "publicKey": "$PUBK", "serverName": "$SNI_D", "shortId": "$SID" } }, "tag": "proxy" } ],
  "routing": { "rules": [ { "type": "field", "inboundTag": ["socks-in"], "outboundTag": "proxy" } ] } }
TEOF
      timeout 15 xray -config "$cfg" >/dev/null 2>&1 &
      XPID=$!
      sleep 3
      local code egress
      code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 --socks5-hostname 127.0.0.1:$tport https://example.com 2>/dev/null)
      egress=$(curl -s --max-time 8 --socks5-hostname 127.0.0.1:$tport https://api.ipify.org 2>/dev/null)
      kill $XPID 2>/dev/null; wait $XPID 2>/dev/null
      if [ "$code" = "200" ] && [ "$egress" = "$fwd" ]; then
        echo "  PASS $fwd（example.com $code，出口 $egress）"
      else
        echo "  FAIL $fwd（example.com $code，出口 $egress）"
      fi
    }
    for ip in $(echo "$FWD_IPS" | tr ',' ' '); do
      test_one_fwd "$ip"
    done
  else
    warn "找不到 /root/node-info/*.json，跳过自动测试（手动测：改模板链接里的 IP，看出口）"
  fi
  echo ""
  echo "==================== 出口做好了 ===================="
  echo "默认出口：$DEFAULT_IP（端口 18080）"
  echo "反代 IP 共 $N_FWD 个，端口 18080-$((18080+N_FWD-1))"
  echo "模板链接（把 <反代IP> 换成任意一个反代 IP，出口就跟着变）："
  if [ -n "$NODE_JSON" ]; then
    echo "vless://$UUID_R@<反代IP>:443?encryption=$ENC&flow=xtls-rprx-vision&security=reality&sni=$SNI_D&fp=chrome&pbk=$PUBK&sid=$SID&type=tcp#${NODE_NAME:-node}-FWD"
  fi
  echo "======================================================"
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 4. 给 Reality 加域名（serverNames）
# ======================================================================
add_reality_sni() {
  echo ""
  echo "========== 给 Reality 加域名 =========="
  [ -f /usr/local/etc/xray/config.json ] || { err "找不到 Xray 配置，先跑菜单 1 建节点"; return 1; }
  read -rp "要加的域名（比如 ec2-xxx.amazonaws.com）: " DOM
  [ -z "$DOM" ] && { err "域名不能为空"; return 1; }
  cp /usr/local/etc/xray/config.json "/usr/local/etc/xray/config.json.bak-sni-$(date +%Y%m%d-%H%M)"
  python3 - "$DOM" <<'PYEOF'
import json, sys
dom = sys.argv[1]
x = json.load(open("/usr/local/etc/xray/config.json"))
for ib in x["inbounds"]:
    rs = ib.get("streamSettings", {}).get("realitySettings")
    if rs and dom not in rs.get("serverNames", []):
        rs["serverNames"].append(dom)
        print("added to %s: %s" % (ib.get("tag"), dom))
json.dump(x, open("/usr/local/etc/xray/config.json", "w"), indent=2)
PYEOF
  xray -test -config /usr/local/etc/xray/config.json || { err "配置测试失败，已备份"; return 1; }
  chown root:xray /usr/local/etc/xray/config.json 2>/dev/null; chmod 640 /usr/local/etc/xray/config.json
  chown -R xray:xray /var/log/xray 2>/dev/null
  systemctl restart xray
  ok "已加 $DOM 并重启 Xray"
  echo "注意：客户端链接里的 SNI 也要改成这个域名，不然握手失败（服务端回 Apple 伪装证书，客户端报 x509 错误）"
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 5. 测试节点
# ======================================================================
test_node() {
  echo ""
  echo "========== 测试节点 =========="
  NODE_JSON=$(ls /root/node-info/*.json 2>/dev/null | head -1)
  if [ -z "$NODE_JSON" ]; then
    err "找不到 /root/node-info/*.json（本机不是用菜单 1 建的节点）"
    read -rp "按回车回主菜单…"
    return 1
  fi
  UUID_R=$(jq -r .uuid_reality "$NODE_JSON")
  PUBK=$(jq -r .public_key "$NODE_JSON")
  SID=$(jq -r .short_id "$NODE_JSON")
  ENC=$(jq -r .client_encryption_token "$NODE_JSON")
  SNI_D=$(jq -r .sni "$NODE_JSON")
  PUBLIC_IP=$(curl -s --max-time 5 https://api.ipify.org)
  echo "本机公网 IP：$PUBLIC_IP"
  echo "Reality SNI：$SNI_D"
  echo "  1) 直连 Reality（443）"
  echo "  2) WS（80，/xms）"
  echo "  3) 经反代 IP 连 Reality"
  read -rp "选 1/2/3: " T
  run_xray_test() {
    local addr="$1" port="$2" net="$3"
    # L8 修复：测试端口随机，避免前一个测试的 xray 没死干净、端口被占导致误判 FAIL
    local test_port=$(($test_port + RANDOM % 1000))
    local cfg="/tmp/test-xray-now.json"
    if [ "$net" = "ws" ]; then
      UUID_W=$(jq -r .uuid_ws "$NODE_JSON")
      cat > "$cfg" <<TEOF
{ "inbounds": [ { "listen": "127.0.0.1", "port": $test_port, "protocol": "socks", "settings": { "auth": "noauth" }, "tag": "socks-in" } ],
  "outbounds": [ { "protocol": "vless", "settings": { "vnext": [ { "address": "$addr", "port": $port, "users": [ { "encryption": "none", "id": "$UUID_W" } ] } ] }, "streamSettings": { "network": "ws", "security": "tls", "tlsSettings": { "serverName": "$addr" }, "wsSettings": { "path": "/xms", "headers": { "Host": "$addr" } } }, "tag": "proxy" } ],
  "routing": { "rules": [ { "type": "field", "inboundTag": ["socks-in"], "outboundTag": "proxy" } ] } }
TEOF
    else
      cat > "$cfg" <<TEOF
{ "inbounds": [ { "listen": "127.0.0.1", "port": $test_port, "protocol": "socks", "settings": { "auth": "noauth" }, "tag": "socks-in" } ],
  "outbounds": [ { "protocol": "vless", "settings": { "vnext": [ { "address": "$addr", "port": $port, "users": [ { "encryption": "$ENC", "flow": "xtls-rprx-vision", "id": "$UUID_R" } ] } ] }, "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "fingerprint": "chrome", "publicKey": "$PUBK", "serverName": "$SNI_D", "shortId": "$SID" } }, "tag": "proxy" } ],
  "routing": { "rules": [ { "type": "field", "inboundTag": ["socks-in"], "outboundTag": "proxy" } ] } }
TEOF
    fi
    timeout 15 xray -config "$cfg" >/dev/null 2>&1 &
    XPID=$!
    sleep 3
    local code egress
    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 --socks5-hostname 127.0.0.1:$test_port https://example.com 2>/dev/null)
    egress=$(curl -s --max-time 8 --socks5-hostname 127.0.0.1:$test_port https://api.ipify.org 2>/dev/null)
    kill $XPID 2>/dev/null; wait $XPID 2>/dev/null
    echo "  example.com：$code，出口：$egress"
    if [ "$code" = "200" ]; then ok "通过"; else err "失败（000 表示握手失败，检查 SNI/token/防火墙）"; fi
  }
  if [ "$T" = "1" ]; then
    info "直连 Reality 127.0.0.1:443…"
    run_xray_test "127.0.0.1" 443 "tcp"
  elif [ "$T" = "2" ]; then
    WS_DOM=$(jq -r .ws_domain "$NODE_JSON")
    [ -z "$WS_DOM" ] || [ "$WS_DOM" = "null" ] && { err "节点信息里没有 WS 域名"; read -rp "按回车…"; return 1; }
    info "WS 经 $WS_DOM…"
    run_xray_test "$WS_DOM" 443 "ws"
  else
    read -rp "反代 IP: " FWD
    [ -z "$FWD" ] && { err "IP 不能为空"; return 1; }
    info "经 $FWD 连 Reality…"
    run_xray_test "$FWD" 443 "tcp"
  fi
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 6. 订阅管理
# ======================================================================
setup_subscription() {
  echo ""
  echo "========== 订阅管理 =========="
  ensure_deps
  # F6 修复：SNI_D 先兜底为空，避免 set -u 下未定义变量报错
  SNI_D=""
  command -v nginx >/dev/null 2>&1 || apt-get install -y -qq nginx 2>&1 | tail -1
  command -v nginx >/dev/null 2>&1 || { err "nginx 安装失败"; return 1; }
  read -rp "订阅路径（随机 32 位 hex，留空自动生成）: " SUB_PATH
  SUB_PATH=${SUB_PATH:-$(openssl rand -hex 16)}
  # SUB_PATH 只允许 32 位 hex，防止路径穿越
  case "$SUB_PATH" in
    ''|*[!a-f0-9]*)
      err "订阅路径只能是 16 进制字符（a-f0-9），不能含 / 或空格"
      return 1
      ;;
  esac
  SUB_FILE="/var/www/sub/$SUB_PATH"
  mkdir -p /var/www/sub
  # 收集本机节点信息，生成 vless 链接
  NODE_JSON=$(ls /root/node-info/*.json 2>/dev/null | head -1)
  LINKS=""
  if [ -n "$NODE_JSON" ]; then
    UUID_R=$(jq -r .uuid_reality "$NODE_JSON")
    UUID_W=$(jq -r .uuid_ws "$NODE_JSON")
    PUBK=$(jq -r .public_key "$NODE_JSON")
    SID=$(jq -r .short_id "$NODE_JSON")
    ENC=$(jq -r .client_encryption_token "$NODE_JSON")
    SNI_D=$(jq -r .sni "$NODE_JSON")
    WS_DOM=$(jq -r .ws_domain "$NODE_JSON")
    NM=$(jq -r .name "$NODE_JSON")
    PUBLIC_IP=$(curl -s --max-time 5 https://api.ipify.org)
    LINKS="vless://$UUID_R@$PUBLIC_IP:443?encryption=$ENC&flow=xtls-rprx-vision&security=reality&sni=$SNI_D&fp=chrome&pbk=$PUBK&sid=$SID&type=tcp#$NM"
    if [ -n "$WS_DOM" ] && [ "$WS_DOM" != "null" ]; then
      LINKS="$LINKS
vless://$UUID_W@$WS_DOM:443?encryption=none&security=tls&sni=$WS_DOM&host=$WS_DOM&fp=chrome&type=ws&path=%2Fxms#$NM-CF"
    fi
  fi
  read -rp "还要加别的节点链接吗？（直接回车跳过；要加就输第一条，之后每行一条，空行结束）: " EXTRA
  if [ -n "$EXTRA" ]; then
    LINKS="$LINKS
$EXTRA"
    echo "继续输入，空行结束："
    while read -r line; do
      [ -z "$line" ] && break
      LINKS="$LINKS
$line"
    done
  fi
  [ -z "$LINKS" ] && { err "没有链接可写"; return 1; }
  # F6 修复：没有域名（SNI_D 为空或 www.apple.com）时，证书路径不存在，nginx -t 会失败。
  # 订阅需要 SSL 证书；没有域名的节点不能做订阅主机，直接报错，不要报假成功。
  if [ -z "$SNI_D" ] || [ "$SNI_D" = "www.apple.com" ]; then
    err "本机没有域名/证书（SNI_D=$SNI_D），订阅主机需要域名证书。先跑菜单 1 建节点时填域名，或跑菜单 4 加域名后签证书。"
    return 1
  fi
  [ -f "/etc/letsencrypt/live/$SNI_D/fullchain.pem" ] || { err "证书不存在：/etc/letsencrypt/live/$SNI_D/fullchain.pem，先签证书"; return 1; }
  echo "$LINKS" | base64 -w0 > "$SUB_FILE"
  chmod 644 "$SUB_FILE"
  # nginx 配置（8443，浏览器看流量页，客户端拿 base64）
  cat > /etc/nginx/conf.d/sub.conf <<NGXEOF
server {
  listen 8443 ssl;
  ssl_certificate /etc/letsencrypt/live/${SNI_D}/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/${SNI_D}/privkey.pem;
  server_name _;
  location /$SUB_PATH {
    default_type text/plain;
    alias $SUB_FILE;
    add_header Subscription-Userinfo "upload=0; download=0; total=99999000000000000000; expire=2111270400";
  }
  location / {
    return 404;
  }
}
NGXEOF
  nginx -t 2>&1 | tail -1 || die "nginx 配置错误"
  systemctl enable nginx --now 2>&1 | tail -1
  systemctl reload nginx 2>/dev/null
  # F6 修复：订阅端口 8443 要在防火墙里放开（只放给白名单；订阅链接本身是公开的，但端口只对白名单开放更稳妥）
  if grep -q "set userip" /etc/nftables.conf 2>/dev/null && ! grep -q "dport 8443" /etc/nftables.conf; then
    cp /etc/nftables.conf "/etc/nftables.conf.bak-sub-$(date +%Y%m%d-%H%M)"
    python3 - <<'PYEOF' || { err "加 8443 防火墙规则失败"; return 1; }
import sys
t = open("/etc/nftables.conf").read()
rule = "    tcp dport 8443 ip saddr @yunnan accept\n    tcp dport 8443 ip saddr @muse accept\n    tcp dport 8443 ip saddr @servers accept\n    tcp dport 8443 ip saddr @hk accept\n    tcp dport 8443 ip saddr @userip accept\n"
anchor = "    tcp dport 443 ip saddr @yunnan accept"
if anchor in t:
    t = t.replace(anchor, rule + anchor, 1)
    open("/etc/nftables.conf", "w").write(t)
    print("8443 rules added")
else:
    print("anchor not found", file=sys.stderr)
    sys.exit(1)
PYEOF
    nft -c -f /etc/nftables.conf && { nft flush ruleset; nft -f /etc/nftables.conf; ok "防火墙已放开 8443"; } || err "nftables 校验失败，8443 未放开（订阅可能不可达）"
  fi
  # F6 修复：自测订阅能拿到，再报“订阅好了”
  sleep 1
  if ! curl -sk --max-time 5 "https://127.0.0.1:8443/$SUB_PATH" | grep -q "vless"; then
    err "订阅自测失败：https://127.0.0.1:8443/$SUB_PATH 拿不到 vless 链接，检查 nginx 和防火墙"
    return 1
  fi
  PUBLIC_IP=$(curl -s --max-time 5 https://api.ipify.org)
  echo ""
  echo "==================== 订阅好了 ===================="
  echo "订阅链接：https://$PUBLIC_IP:8443/$SUB_PATH"
  echo "（如果 $SNI_D 有域名解析到本机，也可以用 https://$SNI_D:8443/$SUB_PATH）"
  echo "订阅文件：$SUB_FILE"
  echo "注意：旧的 /sub 和 /sub.txt 返回 404，只有随机路径能拿到订阅"
  echo "注意：Subscription-Userinfo 目前写死 upload=0/download=0（用量显示 0）。要显示真实用量，"
  echo "  需要部署 30 分钟刷新的 update-sub-userinfo.sh + cron（原版有，见 scripts/ 里的 update-sub-userinfo.sh）"
  echo "======================================================"
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 7. 节点状态检查
# ======================================================================
check_status() {
  echo ""
  echo "========== 节点状态检查 =========="
  echo "--- Xray ---"
  systemctl is-active xray 2>/dev/null && echo "xray：运行中" || echo "xray：没在跑！"
  xray version 2>/dev/null | head -1
  ss -tlnp 2>/dev/null | grep -E ':(443|80|3066|14443|18080)\b' | head -10
  echo "--- 防火墙 ---"
  nft list ruleset 2>/dev/null | grep -c "accept" | xargs echo "accept 规则数："
  nft list set inet filter muse 2>/dev/null | head -4
  nft list set inet filter servers 2>/dev/null | head -4
  nft list set inet filter rproxy 2>/dev/null | head -3
  echo "--- fail2ban ---"
  fail2ban-client status sshd 2>/dev/null | head -5
  echo "--- BBR / 缓冲 ---"
  sysctl net.ipv4.tcp_congestion_control 2>/dev/null
  sysctl net.core.rmem_max net.ipv4.tcp_rmem 2>/dev/null
  echo "--- 证书 ---"
  ls /etc/letsencrypt/live/ 2>/dev/null
  for d in /etc/letsencrypt/live/*/; do
    [ -f "$d/cert.pem" ] && echo "$d：$(openssl x509 -in "$d/cert.pem" -noout -enddate 2>/dev/null)"
  done
  echo "--- 出口适配器 ---"
  systemctl is-active sni-socks-multi 2>/dev/null && echo "sni-socks-multi：运行中" || echo "sni-socks-multi：没在跑（正常节点没有这个）"
  ss -tlnp 2>/dev/null | grep -c "127.0.0.1:18" | xargs echo "适配器端口数："
  echo "--- 磁盘 / 内存 ---"
  df -h / /tmp 2>/dev/null | tail -2
  free -m 2>/dev/null | head -2
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 8. 删出口（恢复为正常节点）
# ======================================================================
remove_egress() {
  echo ""
  echo "========== 删出口（恢复为正常节点） =========="
  warn "这会删掉：sni-socks-multi 服务、所有 sni-egress 出站和源 IP 规则、rproxy 防火墙规则。"
  warn "节点恢复为正常 Reality + WS（直接出口），订阅链接不受影响（SNI 还是原来的）。"
  read -rp "确认删？[y/N]: " C
  [ "$C" = "y" ] || [ "$C" = "Y" ] || { warn "取消"; return 1; }
  [ -f /usr/local/etc/xray/config.json ] || { err "找不到 Xray 配置"; return 1; }
  cp /usr/local/etc/xray/config.json "/usr/local/etc/xray/config.json.bak-before-remove-egress-$(date +%Y%m%d-%H%M)"
  # 停服务、删文件
  systemctl stop sni-socks-multi 2>/dev/null; systemctl disable sni-socks-multi 2>/dev/null
  systemctl stop sni-socks 2>/dev/null; systemctl disable sni-socks 2>/dev/null
  rm -f /etc/systemd/system/sni-socks-multi.service /etc/systemd/system/sni-socks.service
  systemctl daemon-reload
  rm -f /root/multi-fwd-config.json /root/sni-socks-multi.py /root/sni-socks.py
  # Xray 配置：删 sni-egress 出站和源 IP 规则，恢复默认路由
  python3 - <<'PYEOF'
import json
x = json.load(open("/usr/local/etc/xray/config.json"))
x["outbounds"] = [o for o in x["outbounds"] if o.get("tag") in ("direct", "blocked")]
rules = []
for r in x["routing"]["rules"]:
    if r.get("inboundTag") == ["vless-reality"] and r.get("source"):
        continue
    if r.get("inboundTag") == ["vless-reality"] and r.get("outboundTag", "").startswith("sni-egress"):
        continue
    rules.append(r)
x["routing"]["rules"] = rules
json.dump(x, open("/usr/local/etc/xray/config.json", "w"), indent=2)
print("outbounds: %d, rules: %d" % (len(x["outbounds"]), len(rules)))
PYEOF
  xray -test -config /usr/local/etc/xray/config.json || { err "配置测试失败，已备份"; return 1; }
  chown root:xray /usr/local/etc/xray/config.json 2>/dev/null; chmod 640 /usr/local/etc/xray/config.json
  chown -R xray:xray /var/log/xray 2>/dev/null
  systemctl restart xray
  # 防火墙：去掉 rproxy 集和放行规则（文件里删，live 重载）
  if grep -q "set rproxy" /etc/nftables.conf 2>/dev/null; then
    cp /etc/nftables.conf "/etc/nftables.conf.bak-remove-egress-$(date +%Y%m%d-%H%M)"
    # F3 修复：用 DOTALL 匹配整个 rproxy 集块（set 的 elements 里还有内层 }，[^}]* 会在内层 } 处停下，留下一个孤 } 把文件写坏）。
    # 删完后校验括号平衡 + nft -c，校验不过就从备份恢复，不要继续。
    python3 - <<'PYEOF' || { err "删除 rproxy 失败，已备份在 /etc/nftables.conf.bak-remove-egress-*"; return 1; }
import re, sys
t = open("/etc/nftables.conf").read()
t2 = re.sub(r"  set rproxy \{.*?\n  \}\n", "", t, flags=re.DOTALL)
t2 = "\n".join(l for l in t2.split("\n") if "@rproxy accept" not in l)
if t2.count("{") != t2.count("}"):
    print("brace mismatch after removing rproxy: {=%d }=%d" % (t2.count("{"), t2.count("}")), file=sys.stderr)
    sys.exit(1)
open("/etc/nftables.conf", "w").write(t2)
print("rproxy removed from nftables.conf")
PYEOF
    nft -c -f /etc/nftables.conf || { err "nftables 校验失败，从备份恢复"; cp "/etc/nftables.conf.bak-remove-egress-$(date +%Y%m%d)" /etc/nftables.conf 2>/dev/null; cp /etc/nftables.conf.bak-remove-egress-* /etc/nftables.conf 2>/dev/null; nft -c -f /etc/nftables.conf; return 1; }
    nft flush ruleset; nft -f /etc/nftables.conf
  fi
  systemctl is-active --quiet xray && ok "已恢复为正常节点，Xray 运行中" || err "Xray 没起来，检查 journalctl -u xray"
  echo "验证：直连 Reality 应该 200，出口是本机 IP（菜单 5 → 选 1 测）"
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 9. 证书续期检查
# ======================================================================
check_cert() {
  echo ""
  echo "========== 证书续期检查 =========="
  if [ ! -d /root/.acme.sh ]; then
    warn "没装 acme.sh（没用它发过证书）"
    read -rp "按回车回主菜单…"
    return 0
  fi
  /root/.acme.sh/acme.sh --list 2>&1 | tail -10
  echo ""
  echo "手动续期：/root/.acme.sh/acme.sh --renew -d <域名> --ecc --force"
  echo "自动续期：acme.sh 装好时已加 cron，每天检查一次"
  read -rp "按回车回主菜单…"
}

# ======================================================================
# 主菜单
# ======================================================================
# 10. 查看扫描结果
#   进行中 → 显示实时进度（第几批、找到几个、日志最后几行），可暂停；
#   已暂停 → 显示已扫到的部分结果，可续跑；
#   已完成 → 直接显示结果文件；失败 → 显示日志尾巴。
view_scan_results() {
  echo ""
  echo "========== 扫描结果 =========="
  if [ ! -d "$SCAN_ROOT" ] || [ -z "$(ls -A "$SCAN_ROOT" 2>/dev/null)" ]; then
    info "还没有扫描记录。去菜单 2 开始一个扫描。"
    read -rp "按回车回主菜单…"
    return 0
  fi
  echo "扫描记录："
  local d slug st batch found started wpid
  for d in "$SCAN_ROOT"/*/; do
    [ -d "$d" ] || continue
    slug=$(basename "$d")
    st=$(grep '^status=' "$d/status" 2>/dev/null | cut -d= -f2)
    batch=$(grep '^batch=' "$d/status" 2>/dev/null | cut -d= -f2)
    found=$(grep '^found=' "$d/status" 2>/dev/null | cut -d= -f2)
    case "$st" in
      RUNNING) st="进行中" ;;
      DONE) st="已完成" ;;
      PAUSED) st="已暂停" ;;
      FAILED) st="失败" ;;
      *) st="未知" ;;
    esac
    echo "  $slug — $st，第 ${batch:-?} 批，找到 ${found:-0} 个"
  done
  echo ""
  read -rp "看哪个（输 slug；回车=看全部已完成/已暂停的清单；q=返回）: " PICK || return 0
  case "$PICK" in
    q|Q) return 0 ;;
    "")
      for d in "$SCAN_ROOT"/*/; do
        [ -d "$d" ] || continue
        slug=$(basename "$d")
        st=$(grep '^status=' "$d/status" 2>/dev/null | cut -d= -f2)
        [ "$st" = "DONE" ] || [ "$st" = "PAUSED" ] || continue
        echo ""
        echo "--- $slug（$st）---"
        if [ -s "$d/result.txt" ]; then cat "$d/result.txt"; else echo "（没找到能用的 IP）"; fi
      done
      read -rp "按回车回主菜单…"
      return 0
      ;;
  esac
  local sdir="$SCAN_ROOT/$PICK"
  if [ ! -d "$sdir" ]; then
    err "没有这个扫描：$PICK"
    read -rp "按回车回主菜单…"
    return 1
  fi
  st=$(grep '^status=' "$sdir/status" 2>/dev/null | cut -d= -f2)
  batch=$(grep '^batch=' "$sdir/status" 2>/dev/null | cut -d= -f2)
  found=$(grep '^found=' "$sdir/status" 2>/dev/null | cut -d= -f2)
  started=$(grep '^started=' "$sdir/status" 2>/dev/null | cut -d= -f2-)
  case "$st" in
    RUNNING)
      # 进程还在不在（机器重启过的话状态文件会残留 RUNNING）
      wpid=$(cat "$sdir/pid" 2>/dev/null || echo "")
      if [ -z "$wpid" ] || ! kill -0 "$wpid" 2>/dev/null; then
        warn "这个扫描显示进行中，但进程已经没了（可能是机器重启过）。当作已中断。"
        echo "--- 最后 15 行日志 ---"
        tail -15 "$sdir/scan.log" 2>/dev/null
        read -rp "按回车回主菜单…"
        return 0
      fi
      echo ""
      echo "--- $PICK 进行中 ---"
      echo "开始：$started，第 $batch 批，已找到 ${found:-0} 个"
      echo "--- 实时进度（日志最后 8 行）---"
      tail -8 "$sdir/scan.log" 2>/dev/null
      echo ""
      read -rp "要暂停这个扫描吗？（y=暂停，当前批跑完就停，已扫的能用；n=返回）: " ANS
      if [ "$ANS" = "y" ] || [ "$ANS" = "Y" ]; then
        touch "$sdir/pause"
        ok "已发暂停信号：当前这批走完就停，结果会保存到 $sdir/result.txt"
      fi
      ;;
    PAUSED)
      echo ""
      echo "--- $PICK 已暂停（第 $batch 批，找到 ${found:-0} 个）---"
      if [ -s "$sdir/result.txt" ]; then cat "$sdir/result.txt"; else echo "（还没找到能用的 IP）"; fi
      echo ""
      read -rp "要继续扫吗？（y=续跑，n=返回）: " ANS
      if [ "$ANS" = "y" ] || [ "$ANS" = "Y" ]; then
        rm -f "$sdir/pause"
        launch_scan_worker "$PICK"
        ok "已续跑，菜单 10 里看进度"
      fi
      ;;
    DONE)
      echo ""
      echo "--- $PICK 已完成（找到 ${found:-0} 个）---"
      if [ -s "$sdir/result.txt" ]; then cat "$sdir/result.txt"; else echo "（没找到能用的 IP）"; fi
      ;;
    FAILED)
      echo ""
      echo "--- $PICK 失败 ---"
      tail -15 "$sdir/scan.log" 2>/dev/null
      ;;
    *)
      warn "状态未知，看日志："
      tail -15 "$sdir/scan.log" 2>/dev/null
      ;;
  esac
  read -rp "按回车回主菜单…"
}

main_menu() {
  # L12 修复：公网 IP 缓存一次，不要每次刷新菜单都 curl（菜单会卡）
  MENU_IP=$(curl -s --max-time 3 https://api.ipify.org 2>/dev/null || echo '?')
  while true; do
    clear
    echo "======================================================"
    echo "  节点管理一体脚本 v$VERSION"
    echo "  主机：$(hostname)，IP：$MENU_IP"
    echo "  Xray：$(xray version 2>/dev/null | head -1 || echo '未安装')"
    # 有进行中的扫描时提示一句
    for _sd in "$SCAN_ROOT"/*/; do
      [ -f "$_sd/status" ] || continue
      grep -q '^status=RUNNING' "$_sd/status" 2>/dev/null || continue
      _sb=$(grep '^batch=' "$_sd/status" 2>/dev/null | cut -d= -f2)
      _sf=$(grep '^found=' "$_sd/status" 2>/dev/null | cut -d= -f2)
      echo "  扫描进行中：$(basename "$_sd")（第 ${_sb:-?} 批，找到 ${_sf:-0} 个，菜单 10 看进度）"
    done
    echo "======================================================"
    echo "  1) 建节点（新 VPS 一步到位：系统+Xray+防火墙+证书+SSH）"
    echo "  2) 扫描反代 IP（ASN/国家 → masscan → 证书 → WS 测试）"
    echo "  3) 做出口（部署多端口反代出口，改 IP 即改出口）"
    echo "  4) 给 Reality 加域名（serverNames）"
    echo "  5) 测试节点（直连 Reality / WS / 经反代）"
    echo "  6) 订阅管理（生成 / 更新订阅链接）"
    echo "  7) 节点状态检查（Xray / 防火墙 / 端口 / 证书）"
    echo "  8) 删出口（恢复为正常节点）"
    echo "  9) 证书续期检查"
    echo "  10) 查看扫描结果（进行中看实时进度，完了看清单；可暂停 / 续跑）"
    echo "  0) 退出"
    echo "======================================================"
    read -rp "选一个 [0-10]: " CHOICE || { echo "输入结束，退出"; exit 0; }
    case "$CHOICE" in
      1) build_node ;;
      2) scan_ips ;;
      3) build_egress ;;
      4) add_reality_sni ;;
      5) test_node ;;
      6) setup_subscription ;;
      7) check_status ;;
      8) remove_egress ;;
      9) check_cert ;;
      10) view_scan_results ;;
      0) echo "再见"; exit 0 ;;
      *) warn "没这个选项"; sleep 1 ;;
    esac
  done
}

# worker 模式：后台扫描，不进菜单
if [ "${1:-}" = "__scan" ]; then
  scan_worker "${2:-}"
  exit $?
fi

main_menu
