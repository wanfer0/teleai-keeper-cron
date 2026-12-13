#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TeleAI 云电脑保活引擎 —— 复刻 com.xingchen.keeper (TeleHelper) 的核心能力。

完全用 Python 实现，纯 HTTP，不依赖手机/Windows 桌面/App：
  - 滑块验证码自动识别 + 通过（blockPuzzle）
  - 账号密码登录（RSA-OAEP 加密凭据）换取 operationToken(JWT)
  - 直接用现成 JWT（免登录）
  - 心跳保活 POST /instance/heartbeat
  - 实例列表 / 换票 / 重启 / 重建
  - 每日积分领取
  - token 有效性自检（本地解析 exp + 服务端 verify）

鉴权只需要一个 Cookie: operationToken=<jwt> + 3 个固定 header。
无设备指纹、无签名、无设备绑定。

用法见 README.md / 使用说明.txt。
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin

try:
    import urllib.request as _u
    import urllib.error as _ue
except ImportError:
    raise

# ---- 可选依赖：仅在需要滑块/登录时用到 ----
def _need(mod: str, pip: str):
    try:
        return __import__(mod)
    except ImportError:
        print(f"[依赖缺失] 请先安装: pip install {pip}", file=sys.stderr)
        raise

# ================= 常量（来自 APK 反编译）=================
BASE_MGR = "https://agent.teleai.com.cn/teleagent-manager/v1"
BASE_UPMS = "https://www.teleai.com.cn/teleai-api/upms/public"
BASE_SAPI = "https://agent.teleai.com.cn/superCowork/sapi"
CLIENT_ID = "Z2veLLEHhZfq3hb5hWIwqJuPajIuasYi"
REDIRECT_URI = ("https://agent.teleai.com.cn/superCowork/sapi/cowork/auth"
                "?source=4&state=https://agent.teleai.com.cn/teleagent")
AUTH_URL = ("https://www.teleai.com.cn/teleai-api/upms/public/auth/authorize"
            f"?client_id={CLIENT_ID}&redirect_uri="
            "https%3A%2F%2Fagent.teleai.com.cn%2FsuperCowork%2Fsapi%2Fcowork%2Fauth%3Fsource%3D4%26state%3Dhttps%3A%2F%2Fagent.teleai.com.cn%2Fteleagent")

HEADERS_COMMON = {
    "x-client-platform": "web",
    "Origin": "https://agent.teleai.com.cn",
    "Referer": "https://agent.teleai.com.cn/teleagent",
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"),
    "Accept": "application/json, text/plain, */*",
}


# ================= HTTP 工具 =================
def http(method: str, url: str, *, data=None, headers=None, token=None,
         timeout=25, follow=True, want_meta=False):
    """统一 HTTP；返回解析后的 JSON 或 (json, meta)。meta 含 cookie/location/code。"""
    hdr = dict(HEADERS_COMMON)
    if headers:
        hdr.update(headers)
    if token:
        hdr["Cookie"] = f"operationToken={token}"
    body = None
    if data is not None:
        if isinstance(data, (dict, list)):
            body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            hdr["Content-Type"] = "application/json"
        elif isinstance(data, bytes):
            body = data
        else:
            body = str(data).encode("utf-8")
    req = _u.Request(url, data=body, headers=hdr, method=method)

    class _NoRedirect(_u.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = _u.build_opener() if follow else _u.build_opener(_NoRedirect)
    code, resp_headers, raw = 0, {}, b""
    try:
        with opener.open(req, timeout=timeout) as r:
            code = r.status
            resp_headers = dict(r.headers.items())
            raw = r.read()
    except _ue.HTTPError as e:
        code = e.code
        resp_headers = dict(e.headers.items()) if e.headers else {}
        raw = e.read()
    except Exception as e:
        return ({"_net_error": str(e)}, {"code": 0, "headers": {}, "location": None}) if want_meta else {"_net_error": str(e)}

    text = raw.decode("utf-8", "ignore")
    parsed = None
    try:
        parsed = json.loads(text)
    except Exception:
        parsed = {"_raw": text[:2000]}

    meta = {
        "code": code,
        "headers": {k.lower(): v for k, v in resp_headers.items()},
        "location": resp_headers.get("Location") or resp_headers.get("location"),
        "cookie_header": resp_headers.get("Set-Cookie") or resp_headers.get("set-cookie"),
    }
    return (parsed, meta) if want_meta else parsed


def cookie_value(cookie_header: str, name: str):
    if not cookie_header:
        return None
    m = re.search(rf"(?:^|;\s*){re.escape(name)}=([^;]+)", cookie_header)
    return m.group(1).strip() if m else None


# ================= JWT =================
def b64url_decode(s: str) -> bytes:
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s.encode())


def jwt_payload(token: str) -> dict:
    try:
        part = token.split(".")[1]
        return json.loads(b64url_decode(part))
    except Exception:
        return {}


def jwt_exp(token: str) -> int:
    return int(jwt_payload(token).get("exp", 0) or 0)


def jwt_remaining(token: str) -> int:
    exp = jwt_exp(token)
    return int(exp - time.time()) if exp else -1


# ================= 滑块验证码（复刻 CaptchaSolver + solveCaptcha）=================
def solve_offset(original_image_b64: str, jigsaw_image_b64: str | None = None,
                 min_conf: float = 0.6):
    """找出拼图缺口左边缘 x 坐标。

    实测 App 原版「纯白连通域」算法在彩色背景图上会把熊猫白毛当缺口，不稳。
    改用 OpenCV 模板匹配：jigsaw 小块带 alpha，其 RGB 内容就是缺口处原图，
    用 alpha 作 mask 在背景上匹配。置信度 >=min_conf 时才可信（实测 >0.6 必过）。
    返回 (x, confidence)；低置信度返回 (x, conf) 由调用方决定重试取新图。
    """
    import numpy as np

    try:
        cv2 = __import__("cv2")
    except ImportError:
        cv2 = None

    if cv2 is not None:
        def dec(b64):
            return cv2.imdecode(np.frombuffer(base64.b64decode(b64), np.uint8),
                                cv2.IMREAD_UNCHANGED)
        bg = dec(original_image_b64)
        if bg is None:
            return None, 0.0
        if jigsaw_image_b64:
            jg = dec(jigsaw_image_b64)
            if jg is not None and jg.shape[2] == 4:
                alpha = jg[:, :, 3]
                mask = (alpha > 128).astype(np.uint8) * 255
                tmpl = jg[:, :, :3]
                try:
                    res = cv2.matchTemplate(bg[:, :, :3], tmpl,
                                            cv2.TM_CCOEFF_NORMED, mask=mask)
                    colmax = res.max(axis=0)
                    w = bg.shape[1]
                    valid = int(w * 0.78)  # 排除最右侧滑块停放区
                    if valid < 1:
                        valid = len(colmax)
                    x = int(np.argmax(colmax[:valid]))
                    conf = float(colmax[x])
                    return x, conf
                except Exception:
                    pass
    else:
        # 云端轻量降级：PIL + numpy 实现 TM_CCOEFF_NORMED（带 alpha mask）
        import io
        from PIL import Image
        def dec_np(b64):
            return np.asarray(Image.open(io.BytesIO(base64.b64decode(b64))).convert("RGBA"))
        bg4 = dec_np(original_image_b64)
        bg = bg4[:, :, :3].astype(np.float32)
        if jigsaw_image_b64:
            jg = dec_np(jigsaw_image_b64)
            mask = (jg[:, :, 3] > 128).astype(np.float32)
            tmpl = jg[:, :, :3].astype(np.float32)
            th, tw = tmpl.shape[:2]
            m = mask[:, :, None]
            t_mean = (tmpl * m).sum(axis=(0, 1)) / m.sum()
            t_centered = (tmpl - t_mean) * m
            denom = np.sqrt((t_centered ** 2).sum())
            best_x, best_conf, H, W = 0, -2.0, bg.shape[0], bg.shape[1]
            valid = int(W * 0.78)
            for x in range(0, max(1, valid - tw + 1)):
                patch = bg[:, x:x + tw]
                if patch.shape[1] != tw:
                    break
                p_mean = (patch * m).sum(axis=(0, 1)) / m.sum()
                p_centered = (patch - p_mean) * m
                conf = float((p_centered * t_centered).sum() /
                             (np.sqrt((p_centered ** 2).sum()) * denom + 1e-8))
                if conf > best_conf:
                    best_conf, best_x = conf, x
            return best_x, best_conf
        # 无 jigsaw：白块连通域降级
        mn = bg.min(axis=2); mx = bg.max(axis=2)
        white = (mn > 225) & ((mx - mn) < 18)
        cols = white.sum(axis=0)
        xs = np.where(cols > 8)[0]
        if len(xs):
            return int(xs.min()), 0.5
        return None, 0.0
    # 回退：App 原版纯白连通域（部分纯色背景图仍有效）
    mn = bg[:, :, :3].min(axis=2)
    mx = bg[:, :, :3].max(axis=2)
    white = ((mn > 225) & ((mx - mn) < 18)).astype(np.uint8)
    n, labels, stats, cents = cv2.connectedComponentsWithStats(white, 4)
    bl, bs = -1, 0
    for i in range(1, n):
        size = stats[i, cv2.CC_STAT_AREA]
        left = stats[i, cv2.CC_STAT_LEFT]
        if size > 60 and size > bs:
            bs, bl = size, left
    return (max(0, bl - 2), 0.5) if bl >= 0 else (None, 0.0)


def aes_ecb_pkcs5_encrypt(secret_key: str, plaintext: str) -> str:
    """复刻 App 的 AES/ECB/PKCS5Padding，密钥即 secretKey 原始字节。

    App: Cipher.getInstance("AES/ECB/PKCS5Padding").init(key=secretKey.getBytes())
    末尾 Base64.encodeToString(bytes, NO_WRAP)。secretKey 通常 16 字符=AES-128。
    """
    crypto = _need("cryptography", "cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding
    key = secret_key.encode("utf-8")
    # AES key 必须是 16/24/32 字节；App 直接丢进 SecretKeySpec，非法长度会抛异常
    padder = padding.PKCS7(128).padder()
    data = padder.update(plaintext.encode("utf-8")) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out = enc.update(data) + enc.finalize()
    return base64.b64encode(out).decode()


def solve_captcha() -> dict:
    """完整滑块流程：取图 -> 算偏移 -> 加密提交 -> 返回 captchaVerification。"""
    last = "验证码获取失败"
    for attempt in range(6):
        if attempt:
            time.sleep(2)
        resp = http("POST", f"{BASE_UPMS}/captcha/get", data={"captchaType": "blockPuzzle"})
        rep = resp.get("repData") if isinstance(resp, dict) else None
        if not rep:
            last = "验证码获取失败"
            continue
        secret_key = rep.get("secretKey", "")
        token = rep.get("token", "")
        img_b64 = rep.get("originalImageBase64", "")
        jig_b64 = rep.get("jigsawImageBase64", "")
        offset, conf = solve_offset(img_b64, jig_b64)
        if offset is None:
            last = "滑块图未识别到缺口"
            continue
        if conf < 0.6:
            # 置信度低：这张图识别不可靠，直接取新图重试（不浪费 check 次数）
            last = f"滑块识别置信度低({conf:.2f})，换图重试"
            continue
        point_json = f'{{"x":{offset},"y":5}}'
        point_enc = aes_ecb_pkcs5_encrypt(secret_key, point_json)
        check = http("POST", f"{BASE_UPMS}/captcha/check", data={
            "captchaType": "blockPuzzle",
            "pointJson": point_enc,
            "token": token,
        })
        if isinstance(check, dict) and check.get("repCode") == "0000":
            verification = aes_ecb_pkcs5_encrypt(secret_key, f"{token}---{point_json}")
            return {"captchaVerification": verification}
        last = "滑块校验未通过"
    raise RuntimeError(f"滑块验证连续失败：{last}")


# ================= RSA-OAEP 加密密码（复刻 LoginClient）=================
def rsa_encrypt_password(password: str, public_key_b64: str, AAD_fields: str,
                         aes_key: bytes, iv: bytes) -> dict:
    """复刻：AES-GCM 加密密码 + RSA-OAEP 加密 (key||iv)。"""
    Crypto = _need("cryptography", "cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    from cryptography.hazmat.primitives.asymmetric import rsa

    # AES-GCM，AAD = 登录字段串
    enc = Cipher(algorithms.AES(aes_key), modes.GCM(iv)).encryptor()
    enc.authenticate_additional_data(AAD_fields.encode())
    ct = enc.update(password.encode()) + enc.finalize()
    tag = enc.finalize_tag() if hasattr(enc, "finalize_tag") else enc.tag
    ciphertext = ct
    pub_der = base64.b64decode(public_key_b64)
    pub = serialization.load_der_public_key(pub_der)
    encrypted = pub.encrypt(
        aes_key[:28] + iv[:12],
        asym_padding.OAEP(mgf=asym_padding.MGF1(hashes.SHA256()),
                          algorithm=hashes.SHA256(), label=None),
    )
    return {
        "encryptedKeyIv": base64.b64encode(encrypted).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "tag": base64.b64encode(tag).decode(),
    }


def _code_ok(r, expect) -> bool:
    """服务端 code 有时是字符串有时是数字，统一比较。"""
    if not isinstance(r, dict):
        return False
    try:
        return int(r.get("code")) == int(expect)
    except (TypeError, ValueError):
        return False


def get_rsa_public_key():
    """返回 (publicKey, keyId)。code=10980001 为成功。"""
    r = http("GET", f"{BASE_UPMS}/auth/getRsaPublicKey")
    if not _code_ok(r, 10980001):
        raise RuntimeError(f"公钥获取失败: {str(r)[:200]}")
    data = r.get("data") or {}
    return data.get("publicKey", ""), data.get("keyId", "")


def login_by_password(login_name: str, password: str, *, verbose=True) -> str:
    """账号密码全自动登录（含滑块），返回 operationToken。

    关键：必须用持久 CookieJar 维持会话 —— POST 登录在 .teleai.com.cn 域下种 operToken，
    紧随其后的 redirectUri 请求要先带上它，服务端才会签发 operationToken。
    逐请求独立 opener（无 cookie 会话）会被判定为未登录并把 operationToken 清空。
    """
    import secrets
    import http.cookiejar
    import urllib.request as ur
    log = print if verbose else (lambda *a, **k: None)

    cj = http.cookiejar.CookieJar()
    opener = ur.build_opener(ur.HTTPCookieProcessor(cj))
    ua = HEADERS_COMMON["User-Agent"]

    def sess_req(method, url, data=None, headers=None):
        hdr = {"User-Agent": ua, "Accept": "application/json, text/plain, */*"}
        if headers:
            hdr.update(headers)
        body = None
        if data is not None:
            body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            hdr["Content-Type"] = "application/json"
        rq = ur.Request(url, data=body, headers=hdr, method=method)
        try:
            with opener.open(rq, timeout=25) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except _ue.HTTPError as e:
            return e.code, dict(e.headers.items()), e.read()

    log("[1/5] 获取安全公钥")
    public_key, key_id = get_rsa_public_key()
    log("[2/5] 自动识别滑块验证")
    captcha = solve_captcha()
    log("[3/5] 加密登录凭据")
    ts = int(time.time() * 1000)
    request_id = str(uuid.uuid4())
    # AAD/payload 的 keyId 用服务端返回的 keyId；requestId 用本地 uuid（App 反编译确认）。
    aad = (f"loginName={login_name.lower()}&keyId={key_id}&timestamp={ts}"
           f"&requestId={request_id}&clientId={CLIENT_ID}")
    aes_key = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    enc = rsa_encrypt_password(password, public_key, aad, aes_key, iv)
    payload = {
        "loginName": login_name.lower(),
        "keyId": key_id,
        "timestamp": ts,
        "requestId": request_id,
        "redirectUri": REDIRECT_URI,
        "clientId": CLIENT_ID,
        **enc,
        "invitationCode": "",
        "captchaCheckResult": captcha,
        "publicKey": public_key,
    }
    log("[4/5] 校验账号密码")
    code, _hdr, raw = sess_req(
        "POST", f"{BASE_UPMS}/auth/accountNameLogin", data=payload,
        headers={"Origin": "https://www.teleai.com.cn",
                 "Referer": "https://www.teleai.com.cn/master-auth"})
    try:
        r = json.loads(raw.decode("utf-8", "ignore"))
    except Exception:
        r = {}
    if not _code_ok(r, 10980001):
        msg = r.get("message", "登录失败") if isinstance(r, dict) else "登录失败"
        raise RuntimeError(f"{msg}（code={r.get('code') if isinstance(r, dict) else '?'}）")
    redirect = (r.get("data") or {}).get("redirectUri") or REDIRECT_URI
    log("[5/5] 换取会话凭据 operationToken")
    sess_req("GET", redirect, headers={"Origin": "https://agent.teleai.com.cn",
                                       "Referer": "https://agent.teleai.com.cn/teleagent"})
    token = None
    for c in cj:
        if c.name == "operationToken":
            token = c.value
            break
    if not token:
        # 退路：从响应链 cookie 头里找
        token = fetch_operation_token(redirect)
    if not token:
        raise RuntimeError("未拿到 operationToken")
    return token


def fetch_operation_token(url: str) -> str | None:
    """沿 redirect 链跳转，从 Set-Cookie 抓 operationToken（最多 10 跳）。"""
    cur = url
    for _ in range(10):
        resp, meta = http("GET", cur, want_meta=True, follow=False)
        tok = cookie_value(meta.get("cookie_header", ""), "operationToken")
        if tok:
            return tok
        code = meta.get("code", 0)
        loc = meta.get("location")
        if 300 <= code < 400 and loc:
            cur = urljoin(cur, loc)
            continue
        # 有些页面用 JS 跳转
        raw = resp.get("_raw", "") if isinstance(resp, dict) else ""
        m = re.search(r"window\.location(?:\.href)?\s*=\s*['\"]([^'\"]+)['\"]", raw)
        if not m:
            m = re.search(r"location\.replace\(\s*['\"]([^'\"]+)['\"]\s*\)", raw)
        if m:
            cur = urljoin(cur, m.group(1))
            continue
        return None
    return None


def login_by_web(login_url: str | None = None) -> str | None:
    """网页登录：访问授权 URL，沿跳转链从 Cookie 抓 operationToken。"""
    return fetch_operation_token(login_url or AUTH_URL)


# ================= 业务接口 =================
def verify_token(token: str) -> bool:
    if jwt_remaining(token) <= 30:
        return False
    r = http("GET", f"{BASE_MGR}/instance/list", token=token)
    if not isinstance(r, dict):
        return False
    err = r.get("error")
    if isinstance(err, dict) and err.get("code", 0) != 0:
        return False
    return "data" in r or "error" in r


def list_instances(token: str) -> list:
    r = http("GET", f"{BASE_MGR}/instance/list", token=token)
    if not isinstance(r, dict):
        return []
    data = r.get("data")
    if not isinstance(data, list):
        return []
    out = []
    for it in data:
        if not isinstance(it, dict):
            continue
        iid = it.get("id") or it.get("instanceId")
        if not iid:
            continue
        out.append({
            "id": iid,
            "name": it.get("name") or it.get("instanceName") or it.get("title") or it.get("alias") or "",
            "status": it.get("status", -1),
            "expire": it.get("expireTime") or it.get("expiresAt") or "",
            "spec": it.get("spec") or it.get("flavor") or "",
        })
    return out


def heartbeat(token: str, instance_id: str) -> bool:
    r = http("POST", f"{BASE_MGR}/instance/heartbeat", data={"id": instance_id}, token=token)
    return _ok(r)


def start(token: str, instance_id: str) -> bool:
    """开机：实例被平台休眠/关机后拉起（status=3）。"""
    r = http("POST", f"{BASE_MGR}/instance/start", data={"id": instance_id}, token=token)
    return _ok(r)


def connect(token: str, instance_id: str) -> str | None:
    r = http("POST", f"{BASE_MGR}/instance/connect", data={"id": instance_id}, token=token)
    data = r.get("data") if isinstance(r, dict) else None
    return data.get("connectURL") if isinstance(data, dict) else None


def restart(token: str, instance_id: str) -> bool:
    return _ok(http("POST", f"{BASE_MGR}/instance/restart", data={"id": instance_id}, token=token))


def rebuild(token: str, instance_id: str) -> bool:
    return _ok(http("POST", f"{BASE_MGR}/instance/rebuild", data={"id": instance_id}, token=token))


def refresh(token: str, instance_id: str) -> bool:
    return _ok(http("POST", f"{BASE_MGR}/instance/refresh", data={"id": instance_id}, token=token))


def claim_daily(token: str) -> tuple[bool, str]:
    r = http("GET", f"{BASE_SAPI}/user/portal/companyStore/checkTask?type=daily_login", token=token)
    ok = _ok(r)
    return ok, ("已领取或无需领取" if ok else str(r)[:200])


def user_center(token: str) -> dict:
    r = http("GET", f"{BASE_SAPI}/user/portal/companyStore/userCenter", token=token)
    data = r.get("data") if isinstance(r, dict) else None
    return data if isinstance(data, dict) else {}


def _ok(r) -> bool:
    if not isinstance(r, dict):
        return False
    if "_net_error" in r or "_raw" in r:
        return False
    err = r.get("error")
    if isinstance(err, dict) and err.get("code", 0) != 0:
        return False
    return True


# ================= 配置 =================
def load_config(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"配置文件不存在: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def resolve_token(cfg: dict, *, relogin=True) -> str:
    """按优先级拿 token：直接提供 > 网页登录 > 账号密码登录。"""
    # 1) 直接喂 token（环境变量优先，便于 CI 从 Secret 注入）
    tok = os.getenv("TELEAI_TOKEN") or cfg.get("operationToken") or ""
    if tok:
        if verify_token(tok):
            cfg["operationToken"] = tok  # 回写，便于调用方持久化到 Secret
            return tok
        print("[!] 提供的 token 已失效，尝试重新登录", file=sys.stderr)

    # 2) 账号密码登录（含自动滑块）
    login_name = os.getenv("TELEAI_USER") or cfg.get("loginName") or ""
    password = os.getenv("TELEAI_PASS") or cfg.get("password") or ""
    if login_name and password and relogin:
        tok = login_by_password(login_name, password)
        if tok:
            cfg["operationToken"] = tok
            return tok

    # 3) 网页登录 URL
    web = cfg.get("webLoginUrl")
    if web:
        tok = login_by_web(web)
        if tok:
            cfg["operationToken"] = tok
            return tok

    raise RuntimeError("没有可用 token：请在 config.json 填 operationToken 或 loginName+password")


def save_config(path: str, cfg: dict):
    Path(path).write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")


# ================= 主命令 =================
def cmd_status(cfg_path, args):
    cfg = load_config(cfg_path)
    tok = resolve_token(cfg)
    rem = jwt_remaining(tok)
    print(f"token 有效 | 剩余 {rem//3600}小时{(rem%3600)//60}分 | 服务端校验={'通过' if verify_token(tok) else '失败'}")
    insts = list_instances(tok)
    print(f"实例数: {len(insts)}")
    for i in insts:
        print(f"  - {i['name'] or '(未命名)'} | id={i['id']} | status={i['status']} | 到期={i['expire']}")
    uc = user_center(tok)
    if uc:
        print(f"积分: {uc.get('current_points_balance')} | 套餐: {uc.get('plan_display_name')}")
    save_config(cfg_path, cfg)


def cmd_heartbeat(cfg_path, args):
    cfg = load_config(cfg_path)
    tok = resolve_token(cfg)
    insts = list_instances(tok)
    if not insts:
        print("[!] 没有找到实例")
        return
    targets = [x for x in insts if not args.only or x["id"] in args.only]
    ok_n = 0
    for inst in targets:
        ok = heartbeat(tok, inst["id"])
        print(f"心跳 {inst['name'] or inst['id']}: {'OK' if ok else 'FAIL'}")
        ok_n += 1 if ok else 0
    save_config(cfg_path, cfg)
    print(f"心跳完成: {ok_n}/{len(targets)} 成功")
    if ok_n == 0:
        sys.exit(2)


def cmd_daemon(cfg_path, args):
    """单进程内循环心跳，绕过 GitHub Actions 高频 cron 限流。
    一次触发跑 minutes 分钟，每 interval 秒发一次心跳 + 关机拉起。
    """
    cfg = load_config(cfg_path)
    minutes = getattr(args, "minutes", 50) or 50
    interval = getattr(args, "interval", 60) or 60
    deadline = time.time() + minutes * 60
    print(f"[{_now()}] daemon 启动：{minutes} 分钟，每 {interval}s 心跳，关机自动拉起", flush=True)
    tok = resolve_token(cfg)
    beat = 0
    started = 0
    last_checkin_day = ""
    while time.time() < deadline:
        try:
            if not tok or jwt_remaining(tok) < 600 or not verify_token(tok):
                tok = resolve_token(cfg)  # 过期自动重登
            insts = list_instances(tok)
            for inst in insts:
                iid = inst["id"]
                st = inst.get("status")
                if str(st) in ("3", "-1"):
                    print(f"[{_now()}] {inst.get('name') or iid} 关机，执行开机拉起", flush=True)
                    if start(tok, iid):
                        started += 1
                        time.sleep(3)
                if heartbeat(tok, iid):
                    beat += 1
            # 每天首次拍顺带签到（当天只签一次）
            import datetime as _dt
            _today = (_dt.datetime.utcnow() + _dt.timedelta(hours=8)).strftime("%Y-%m-%d")
            if cfg.get("claimDaily", True) and _today != last_checkin_day:
                ok, msg = claim_daily(tok)
                print(f"[{_now()}] 签到: {'OK' if ok else 'SKIP'} ({msg})", flush=True)
                last_checkin_day = _today
        except Exception as e:
            print(f"[{_now()}] daemon 单轮异常: {str(e)[:150]}", flush=True)
            try:
                tok = resolve_token(cfg)
            except Exception:
                pass
        print(f"[{_now()}] 心跳累计 {beat} 次，拉起 {started} 次", flush=True)
        time.sleep(interval)
    save_config(cfg_path, cfg)
    print(f"[{_now()}] daemon 结束：共心跳 {beat} 次，拉起 {started} 次", flush=True)


def cmd_once(cfg_path, args):
    """完整一轮：token 检查/续期 -> 实例列表 -> 心跳 -> 每日积分 -> 掉线自愈。"""
    cfg = load_config(cfg_path)
    tok = resolve_token(cfg)
    print(f"[{_now()}] token 剩余 {jwt_remaining(tok)//60} 分钟")
    insts = list_instances(tok)
    print(f"实例数: {len(insts)}")
    ok_n = 0
    for inst in insts:
        iid = inst["id"]
        nm = inst["name"] or iid
        st = inst.get("status")
        # 关机(status=3)必须先开机拉起，心跳对已关机实例无效。
        # 天翼公众版：断开连接 1 小时休眠、24 小时关机，属平台硬规则，
        # 心跳只能重置 10 分钟闲置倒计时，挡不住 1 小时休眠；唯一解法是掉线即拉起。
        if str(st) == "3" or str(st) == "-1":
            print(f"  {nm} 已关机(status={st})，执行开机拉起...")
            started = start(tok, iid)
            print(f"    开机: {'OK' if started else 'FAIL'}")
            time.sleep(3)  # 等待状态切换
        good = heartbeat(tok, iid)
        print(f"  心跳 {nm}: {'OK' if good else 'FAIL'}")
        if good:
            ok_n += 1
        # 掉线自愈：仍异常则 connect 换票保活连接链路
        if st not in (0, 1, 2, None) and cfg.get("autoHeal"):
            print(f"  {nm} 状态异常({st})，尝试换票...")
            url = connect(tok, iid)
            print(f"    换票: {'OK' if url else 'FAIL'}")
            if cfg.get("autoRebuild") and not url:
                print("    尝试重建实例...")
                print(f"    rebuild: {'OK' if rebuild(tok, iid) else 'FAIL'}")
    if cfg.get("claimDaily", True):
        ok, msg = claim_daily(tok)
        print(f"每日积分: {'OK' if ok else 'SKIP'} ({msg})")
    save_config(cfg_path, cfg)
    print(f"[{_now()}] 完成: 心跳 {ok_n}/{len(insts)} 成功")
    if insts and ok_n == 0:
        sys.exit(2)


def cmd_login(cfg_path, args):
    cfg = load_config(cfg_path)
    login_name = args.user or os.getenv("TELEAI_USER") or cfg.get("loginName")
    password = args.password or os.getenv("TELEAI_PASS") or cfg.get("password")
    if not login_name or not password:
        print("请提供账号密码：-u 账号 -p 密码，或写进 config.json", file=sys.stderr)
        sys.exit(1)
    tok = login_by_password(login_name, password)
    cfg["loginName"] = login_name
    cfg["operationToken"] = tok
    save_config(cfg_path, cfg)
    print(f"登录成功，token 已保存，剩余 {jwt_remaining(tok)//60} 分钟")


def cmd_solve(cfg_path, args):
    v = solve_captcha()
    print("滑块通过:", json.dumps(v, ensure_ascii=False)[:120], "...")


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def main():
    ap = argparse.ArgumentParser(description="TeleAI 云电脑保活引擎")
    ap.add_argument("--config", default=str(Path(__file__).with_name("config") / "config.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="查看 token 与实例状态").set_defaults(fn=cmd_status)
    sub.add_parser("heartbeat", help="只发心跳").set_defaults(fn=cmd_heartbeat)
    dp = sub.add_parser("daemon", help="单进程循环心跳（绕开GitHub限流）")
    dp.add_argument("--minutes", type=int, default=50, help="运行时长分钟，默认50")
    dp.add_argument("--interval", type=int, default=60, help="心跳间隔秒，默认60")
    dp.set_defaults(fn=cmd_daemon)
    hp = sub.add_parser("once", help="完整一轮（心跳+积分+自愈）")
    hp.add_argument("--only", nargs="*", help="只对指定实例ID操作")
    hp.set_defaults(fn=cmd_once)
    lp = sub.add_parser("login", help="账号密码登录换 token")
    lp.add_argument("-u", "--user")
    lp.add_argument("-p", "--password")
    lp.set_defaults(fn=cmd_login)
    sub.add_parser("solve", help="测试滑块识别").set_defaults(fn=cmd_solve)

    args = ap.parse_args()
    try:
        args.fn(args.config, args)
    except Exception as e:
        print(f"[错误] {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
