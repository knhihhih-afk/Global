# -*- coding: utf-8 -*-
import json, base64, datetime, re, http.client, ssl, gzip, asyncio, gc, sys, os, time
import threading, queue, socket, struct, traceback, uuid, codecs, hmac, hashlib, string, random
from io import BytesIO
from datetime import datetime, timedelta

import jwt, urllib3, requests
from protobuf_decoder.protobuf_decoder import Parser
from google.protobuf.timestamp_pb2 import Timestamp
from rich.console import Console
from cfonts import render, say
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import keys
from xAlInAs import *

# ✅ محرك تسجيل الدخول الجديد
from login_engine import do_login, LAST_ERROR, update_version

ACCOUNTS_FILE = "accounts.txt"
TCPOB_FILE = "xAlInAs.json"
TG = "@SPY_F.K"
RCD = 1
RDT = .1
RES = 20000
OBV = "ob55"
RF = False
RAF = {"ME": ACCOUNTS_FILE}
ADMIN_UID = "7909163333"

xAlInAs_enc  = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
xAlInAs_enc1 = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])
xAlInAs_key  = b"Yg&tc%DEuh6%Zc^8"
xAlInAs_iv   = b"6oyZDr22E3ychjM%"

LOGIN_SERVERS = [
    "https://loginbp.ppmainecoonghj.com/"
]

console = Console()
lock = threading.Lock()
sem = threading.Semaphore(10000)
connected_bots = {}
connected_lock = threading.Lock()
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

login_url = LOGIN_SERVERS[0]
ob = "OB55"
verr = None
host = "loginbp.ppmainecoonghj.com"

# ✅ متغير العدّاد (كان ناقصاً)
active_count = 0

GRANT_URL = "https://ffmconnect.ppmainecoonghj.com/api/v2/oauth/guest/token:grant"
API_HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
API_SECRET_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
AES_KEY_G = b'Yg&tc%DEuh6%Zc^8'
AES_IV_G = b'6oyZDr22E3ychjM%'

REGION_LANG = {
    "BD": "bn", "IND": "hi", "PK": "ur", "SG": "en", "ID": "id",
    "ME": "ar", "VN": "vi", "TW": "zh", "CIS": "ru", "TH": "th",
    "EU": "en", "US": "en", "SAC": "es", "LK": "en", "BR": "pt",
}

GHOST_MAX_TRIES = 1000000000
GHOST_RETRY_DELAY = 0.0001
MSG_TRIES = 1000000000
MSG_DELAY = 0.05
BURST_TIME = 12.0

CHAT_AUTH_WAIT   = 0.20
CHAT_JOIN_WAIT   = 0.30
CHAT_RETRY_DELAY = 0.10

JOIN_TIMEOUT = 2.0
JOIN_REFRESH = 0.005
CYCLE_RETRY_DELAY = 0.1
JOIN_MAX_TRIES = 100
PACKET_RESEND = 50

AUTH_RETRY_DELAY = 3.0
BOT_CRASH_RESTART_DELAY = 2.0

# ✅ المعلومات الجديدة
INSTAGRAM = "@SPY_FEK"
TELEGRAM = "@SPY_F.K"
OWNER_NAME = "SPY"

HR = {
    "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
    "Accept": "*/*",
    "Accept-Encoding": "deflate, gzip",
    "X-GA-SV": "1790797445",
    "Authorization": "Bearer",
    "X-GA": "v1 1",
    "ReleaseVersion": ob,
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Unity-Version": "2018.4.12f1",
}

COLORS = [
    "32CD32", "00BFFF", "00FA9A", "90EE90", "FF4500", "FF6347", "FF69B4",
    "FF8C00", "FFD700", "FFDAB9", "F0F0F0", "F0E68C", "D3D3D3", "A9A9A9",
    "D2691E", "CD853F", "BC8F8F", "6A5ACD", "483D8B", "4682B4", "9370DB",
    "C71585", "FFA07A", "FF0000", "00FF00", "0000FF", "FFFF00", "FF00FF",
    "00FFFF", "FFFFFF", "FF1493", "7CFC00", "DC143C", "00CED1", "9400D3",
    "F08080", "20B2AA", "B22222", "DAA520", "00FF7F", "6495ED", "DDA0DD",
    "2E8B57", "3CB371", "6B8E23", "808000", "B8860B", "CD5C5C", "8B0000",
]

def ArA_CoLor():
    return random.choice(COLORS)

def xAlInAs_add_bot(b, o, r):
    with connected_lock:
        connected_bots[b] = {
            'bot_uid': b, 'original_uid': o, 'region': r,
            'time': datetime.now().strftime("%H:%M:%S"),
        }

def xAlInAs_remove_bot(b):
    with connected_lock:
        connected_bots.pop(b, None)

def xAlInAs_find_proto_start(d):
    if not d:
        return 0
    for i, x in enumerate(d):
        if x == 0x08:
            return i
    return 0

def xAlInAs_read_varint(d, p):
    v = 0
    s = 0
    while True:
        if p >= len(d):
            raise ValueError("truncated")
        b = d[p]
        p += 1
        v |= (b & 0x7F) << s
        if not b & 0x80:
            return v, p
        s += 7
        if s > 70:
            raise ValueError("too long")

def xAlInAs_is_printable(t):
    return all(c.isprintable() or c in "\r\n\t" for c in t)

def xAlInAs_put_field(r, k, v):
    if k in r:
        if type(r[k]) is not list:
            r[k] = [r[k]]
        r[k].append(v)
    else:
        r[k] = v

def xAlInAs_proto_decode(d, depth=0):
    r = {}
    p = 0
    try:
        while p < len(d):
            tag, p = xAlInAs_read_varint(d, p)
            f = tag >> 3
            w = tag & 7
            if f <= 0:
                raise ValueError("bad")
            if w == 0:
                v, p = xAlInAs_read_varint(d, p)
            elif w == 1:
                if p + 8 > len(d):
                    raise ValueError("trunc")
                v = struct.unpack("<Q", d[p:p + 8])[0]
                p += 8
            elif w == 2:
                ln, p = xAlInAs_read_varint(d, p)
                if p + ln > len(d):
                    raise ValueError("trunc")
                raw = d[p:p + ln]
                p += ln
                try:
                    tx = raw.decode("utf-8")
                    if xAlInAs_is_printable(tx):
                        v = tx
                    else:
                        n = xAlInAs_proto_decode(raw, depth + 1)
                        v = n if n else raw.hex()
                except:
                    try:
                        n = xAlInAs_proto_decode(raw, depth + 1)
                        v = n if n else raw.hex()
                    except:
                        v = raw.hex()
            elif w == 5:
                if p + 4 > len(d):
                    raise ValueError("trunc")
                v = struct.unpack("<I", d[p:p + 4])[0]
                p += 4
            else:
                raise ValueError("bad wire")
            xAlInAs_put_field(r, str(f), v)
        return r
    except:
        return r

def xAlInAs_get_raw_field(d, tf):
    try:
        p = 0
        while p < len(d):
            tag, p = xAlInAs_read_varint(d, p)
            f = tag >> 3
            w = tag & 7
            if w == 0:
                v, p = xAlInAs_read_varint(d, p)
            elif w == 1:
                if p + 8 > len(d):
                    return None
                v = d[p:p + 8]
                p += 8
            elif w == 2:
                ln, p = xAlInAs_read_varint(d, p)
                if p + ln > len(d):
                    return None
                v = d[p:p + ln]
                p += ln
            elif w == 5:
                if p + 4 > len(d):
                    return None
                v = d[p:p + 4]
                p += 4
            else:
                return None
            if f == tf:
                return v
        return None
    except:
        return None

def xAlInAs_to_text(v):
    if type(v) is str:
        return v
    if type(v) is bytes:
        return v.decode("utf-8", errors="ignore")
    return str(v)

def xAlInAs_varint_encode(v):
    o = bytearray()
    v = int(v)
    while v > 127:
        o.append((v & 127) | 128)
        v >>= 7
    o.append(v)
    return bytes(o)

def xAlInAs_proto_encode(fields):
    o = bytearray()
    for f, v in fields.items():
        if type(v) is dict:
            n = xAlInAs_proto_encode(v)
            o.extend(xAlInAs_varint_encode((f << 3) | 2))
            o.extend(xAlInAs_varint_encode(len(n)))
            o.extend(n)
        elif type(v) is int:
            o.extend(xAlInAs_varint_encode(f << 3))
            o.extend(xAlInAs_varint_encode(v))
        elif type(v) is str:
            e = v.encode()
            o.extend(xAlInAs_varint_encode((f << 3) | 2))
            o.extend(xAlInAs_varint_encode(len(e)))
            o.extend(e)
        elif type(v) is bytes:
            o.extend(xAlInAs_varint_encode((f << 3) | 2))
            o.extend(xAlInAs_varint_encode(len(v)))
            o.extend(v)
    return bytes(o)

def xAlInAs_build_auth_token(uid, token, ts, key, iv, mode="online"):
    ah = f"{int(uid):x}".zfill(16)
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(token.encode(), 16)).hex()
    th = f"{int(ts):x}"
    if len(th) % 2: th = "0" + th
    tsz = f"{len(enc)//2:02x}"
    pad_ = "00000" if mode == "chat" else "0000000000000"
    return f"9015{ah}{th}{pad_}{tsz}{enc}"

def xAlInAs_online_keepalive(ip, port, auth_online, key, iv, bot_uid):
    while True:
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(20)
            s.connect((ip, int(port)))
            s.sendall(bytes.fromhex(auth_online))
            lk = time.time()
            while True:
                try:
                    s.settimeout(3)
                    d = s.recv(8192)
                    if not d:
                        break
                except socket.timeout:
                    pass
                if time.time() - lk > 20:
                    try:
                        s.sendall(send_keep_alive(key, iv))
                        lk = time.time()
                    except:
                        break
        except:
            pass
        try:
            if s:
                s.close()
        except:
            pass
        time.sleep(10)

class xAlInAsClient:
    def __init__(self, uid, password, region):
        self.uid = uid
        self.password = password
        self.region = region
        self.bot_uid = "Unknown"
        self.running = True
        self.target_found = False
        self.login_success = False

    def _do_login_sync(self):
        async def _wrap():
            return await do_login(self.uid, self.password, self.region)
        try:
            return asyncio.run(_wrap())
        except Exception as e:
            with lock:
                console.print(f"[red]{self.uid} {self.region} login wrapper error: {type(e).__name__}[/red]")
            return None

    def xAlInAs_all(self):
        global active_count, RF
        with sem:
            with lock:
                active_count += 1

            auth_online = None
            ip = None
            port = None
            ip2 = None
            port2 = None
            key = None
            iv = None

            while self.running and not RF:
                auth_attempts = 0
                saved_data = None

                while self.running and not RF:
                    auth_attempts += 1
                    res = self._do_login_sync()

                    if res:
                        try:
                            ac = xAlInAs_build_auth_token(
                                int(res["bot_uid"]), res["token"],
                                int(res["timestamp"]), res["key"], res["iv"],
                                mode="chat"
                            )
                            ao = xAlInAs_build_auth_token(
                                int(res["bot_uid"]), res["token"],
                                int(res["timestamp"]), res["key"], res["iv"],
                                mode="online"
                            )
                            saved_data = {
                                "auth": ac,
                                "auth_online": ao,
                                "ip": res["online_ip"],
                                "port": res["online_port"],
                                "ip2": res["chat_ip"],
                                "port2": res["chat_port"],
                                "key": res["key"],
                                "iv": res["iv"],
                                "bot_uid": res["bot_uid"],
                                "account_name": res.get("account_name", "Unknown"),
                            }
                            break
                        except Exception as e:
                            with lock:
                                console.print(f"[red]{self.uid} token build error: {type(e).__name__}[/red]")
                    else:
                        stage = LAST_ERROR.get(str(self.uid), "unknown")
                        with lock:
                            console.print(
                                f"[red]{self.uid} {self.region} Auth Failed "
                                f"(attempt {auth_attempts} | {stage}) "
                                f"retry in {AUTH_RETRY_DELAY}s...[/red]"
                            )
                    time.sleep(AUTH_RETRY_DELAY)

                if not saved_data:
                    with lock:
                        active_count -= 1
                    return

                auth_online = saved_data["auth_online"]
                auth = saved_data["auth"]
                ip = saved_data["ip"]
                port = saved_data["port"]
                ip2 = saved_data["ip2"]
                port2 = saved_data["port2"]
                key = saved_data["key"]
                iv = saved_data["iv"]
                self.bot_uid = saved_data["bot_uid"]

                with lock:
                    console.print(
                        f"[green]Bot {self.bot_uid} ({saved_data['account_name']}) "
                        f"{self.region} LOGGED IN[/green]"
                    )
                self.login_success = True

                try:
                    t = threading.Thread(
                        target=xAlInAs_online_keepalive,
                        args=(ip, int(port), auth_online, key, iv, self.bot_uid),
                        daemon=True,
                    )
                    t.start()
                    xAlInAs_add_bot(self.bot_uid, str(self.uid), self.region)
                except:
                    pass

                try:
                    b64 = auth.split(".")[1] + "=" * ((4 - len(auth.split(".")[1]) % 4) % 4)
                    bot_info = json.loads(base64.urlsafe_b64decode(b64).decode())
                    bot_uid_real = bot_info.get("account_id", "0")
                except:
                    bot_uid_real = self.bot_uid

                cycle_num = 0
                while self.running and not RF:
                    cycle_num += 1
                    sock = None
                    target_uid = None
                    squad_code = None
                    code = None
                    try:
                        for attempt in range(JOIN_MAX_TRIES):
                            if RF or not self.running:
                                break
                            try:
                                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 524288)
                                sock.settimeout(0.4)
                                sock.connect((ip, int(port)))
                                sock.sendall(bytes.fromhex(auth_online))
                                time.sleep(0.001)
                                deadline = time.time() + JOIN_TIMEOUT
                                last_send = 0
                                while time.time() < deadline:
                                    if RF or not self.running:
                                        break
                                    if time.time() - last_send > JOIN_REFRESH:
                                        try:
                                            sock.sendall(Join_Sq(key, iv))
                                            last_send = time.time()
                                        except:
                                            break
                                    try:
                                        sock.settimeout(0.1)
                                        data = sock.recv(65536)
                                        if not data:
                                            break
                                        hex_data = data.hex()
                                        if hex_data.startswith('0500') and len(hex_data) > 100:
                                            try:
                                                js = DeCode_PackEt(hex_data[10:])
                                                if js:
                                                    packet = json.loads(js)
                                                    try:
                                                        t_uid = packet.get('5', {}).get('data', {}).get('1', {}).get('data')
                                                        sq = packet.get('5', {}).get('data', {}).get('31', {}).get('data')
                                                        ch = packet.get('5', {}).get('data', {}).get('17', {}).get('data')
                                                    except:
                                                        t_uid, sq, ch = None, None, None
                                                    if t_uid and sq and ch:
                                                        target_uid = t_uid
                                                        squad_code = sq
                                                        code = ch
                                                        break
                                            except:
                                                pass
                                    except socket.timeout:
                                        continue
                                    except (ConnectionResetError, OSError):
                                        break
                                    except:
                                        continue
                                if target_uid:
                                    break
                                try:
                                    sock.close()
                                except:
                                    pass
                                sock = None
                                time.sleep(CYCLE_RETRY_DELAY)
                            except:
                                try:
                                    if sock:
                                        sock.close()
                                except:
                                    pass
                                sock = None
                                time.sleep(CYCLE_RETRY_DELAY)

                        if not sock or not target_uid:
                            time.sleep(0.01)
                            continue

                        self.target_found = True
                        with lock:
                            console.print(f"[cyan]{self.bot_uid} JOINED cycle {cycle_num} -> {target_uid}[/cyan]")

                        try:
                            sock.close()
                        except:
                            pass
                        sock = None

                        ghost_count = 0
                        msg_count = 0
                        inv_count = 0
                        sock_online = None
                        sock_chat = None

                        try:
                            sock_online = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                            sock_online.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                            sock_online.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 524288)
                            sock_online.settimeout(0.4)
                            sock_online.connect((ip, int(port)))
                            sock_online.sendall(bytes.fromhex(auth_online))
                            time.sleep(0.001)
                        except:
                            sock_online = None

                        for _ in range(4):
                            try:
                                sock_chat = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                                sock_chat.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                                sock_chat.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 524288)
                                sock_chat.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                                sock_chat.settimeout(6.0)
                                sock_chat.connect((ip2, int(port2)))
                                sock_chat.sendall(bytes.fromhex(auth))
                                time.sleep(CHAT_AUTH_WAIT)
                                sock_chat.sendall(dance(code, target_uid, key, iv))
                                time.sleep(CHAT_JOIN_WAIT)
                                try:
                                    sock_chat.settimeout(0.05)
                                    while True:
                                        d = sock_chat.recv(4096)
                                        if not d:
                                            break
                                except socket.timeout:
                                    pass
                                sock_chat.settimeout(6.0)
                                break
                            except:
                                try:
                                    if sock_chat:
                                        sock_chat.close()
                                except:
                                    pass
                                sock_chat = None
                                time.sleep(CHAT_RETRY_DELAY)

                        if sock_online:
                            try:
                                sock_online.sendall(xAlInAs_SendInv(bot_uid_real, target_uid, key, iv))
                                inv_count += 1
                            except:
                                pass

                            for _ in range(3):
                                try:
                                    sock_online.sendall(Join_Sq(key, iv))
                                    time.sleep(0.002)
                                except:
                                    break

                            start = time.time()
                            while self.running and time.time() - start < BURST_TIME:
                                try:
                                    color = ArA_CoLor()
                                    pkt = Send_GhosTs(target_uid, f"[C][b][{color}]{OWNER_NAME} : [ffffff]{TELEGRAM}", squad_code, key, iv)
                                    sock_online.sendall(pkt)
                                    ghost_count += 1
                                    if ghost_count % 10 == 0:
                                        try:
                                            sock_online.sendall(Join_Sq(key, iv))
                                        except:
                                            pass
                                    time.sleep(GHOST_RETRY_DELAY)
                                except (ConnectionResetError, BrokenPipeError, OSError):
                                    break
                                except:
                                    continue

                        if sock_chat:
                            i = 0
                            # ✅ الرسائل الجديدة
                            msgs = [
                                f"🔥 {OWNER_NAME} 🔥",
                                f"📸 Instagram : {INSTAGRAM}",
                                f"✈️ Telegram : {TELEGRAM}",
                                f"💎 Follow Me : {INSTAGRAM}",
                                f"📩 Contact : {TELEGRAM}",
                                f"⭐ {OWNER_NAME} ⭐",
                                f"🎯 IG : {INSTAGRAM}",
                                f"🚀 TG : {TELEGRAM}",
                                f"💫 Add Me : {INSTAGRAM}",
                                f"✨ DM Me : {TELEGRAM}",
                                f"👑 {OWNER_NAME} 👑",
                                f"🔗 {INSTAGRAM} | {TELEGRAM}",
                            ]
                            start = time.time()
                            while self.running and time.time() - start < BURST_TIME:
                                try:
                                    color = ArA_CoLor()
                                    tpl = msgs[i % len(msgs)]
                                    pkt = xAlInAs_Msg(f"[b][c][{color}]{tpl}", target_uid, bot_uid_real, key, iv)
                                    try:
                                        sock_chat.sendall(pkt)
                                        msg_count += 1
                                        i += 1
                                        time.sleep(MSG_DELAY)
                                    except (ConnectionResetError, BrokenPipeError, OSError):
                                        try:
                                            sock_chat.close()
                                        except:
                                            pass
                                        sock_chat = None
                                        for _ in range(4):
                                            try:
                                                sock_chat = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                                                sock_chat.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                                                sock_chat.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 524288)
                                                sock_chat.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                                                sock_chat.settimeout(6.0)
                                                sock_chat.connect((ip2, int(port2)))
                                                sock_chat.sendall(bytes.fromhex(auth))
                                                time.sleep(CHAT_AUTH_WAIT)
                                                sock_chat.sendall(dance(code, target_uid, key, iv))
                                                time.sleep(CHAT_JOIN_WAIT)
                                                break
                                            except:
                                                try:
                                                    if sock_chat:
                                                        sock_chat.close()
                                                except:
                                                    pass
                                                sock_chat = None
                                                time.sleep(CHAT_RETRY_DELAY)
                                        if not sock_chat:
                                            break
                                        time.sleep(0.20)
                                except:
                                    continue

                        if sock_online:
                            try:
                                sock_online.sendall(ExiT(key, iv))
                                time.sleep(0.001)
                            except:
                                pass

                        try:
                            if sock_online:
                                sock_online.close()
                        except:
                            pass
                        try:
                            if sock_chat:
                                sock_chat.close()
                        except:
                            pass

                        with lock:
                            console.print(f"[magenta]{self.bot_uid} CYCLE {cycle_num} -> ghost={ghost_count} msg={msg_count} inv={inv_count}[/magenta]")
                        with lock:
                            console.print(f"[yellow]{self.bot_uid} LEFT cycle {cycle_num}[/yellow]")

                        time.sleep(0.01)

                    except Exception as e:
                        with lock:
                            console.print(f"[red]{self.bot_uid} cycle err: {type(e).__name__}[/red]")
                        try:
                            if sock:
                                sock.close()
                        except:
                            pass
                        time.sleep(0.01)

                xAlInAs_remove_bot(self.bot_uid)
                return

def xAlInAs_load_file(fp):
    accs = []
    try:
        with open(fp, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    parts = line.split(':')
                    if len(parts) >= 2:
                        u = parts[0].strip()
                        p = ':'.join(parts[1:]).strip()
                        if u and p:
                            accs.append((u, p))
    except:
        pass
    return accs

def xAlInAs_load_all():
    all_ = []
    for region, fp in RAF.items():
        for u, p in xAlInAs_load_file(fp):
            all_.append((u, p, region))
    random.shuffle(all_)
    return all_

def xAlInAs_run_bot(uid, password, region):
    while True:
        try:
            xAlInAsClient(uid, password, region).xAlInAs_all()
        except Exception as e:
            print(f"[{uid}] BOT CRASH: {type(e).__name__}: {e}, restart in {BOT_CRASH_RESTART_DELAY}s")
        time.sleep(BOT_CRASH_RESTART_DELAY)

def xAlInAs_start_all():
    accs = xAlInAs_load_all()
    if not accs:
        console.print("[red]No accounts found in accounts.txt[/red]")
        return
    console.print(f"[green]Total Accounts {len(accs)}[/green]")
    threads = []
    for u, p, r in accs:
        t = threading.Thread(target=xAlInAs_run_bot, args=(u, p, r), daemon=True)
        t.start()
        threads.append(t)
    return threads

def xAlInAs_restart_loop():
    while True:
        time.sleep(60)

if __name__ == "__main__":
    threading.Thread(target=xAlInAs_restart_loop, daemon=True).start()

    console.print("[bold green]SCRIPT STARTED (Ctrl+C to stop)[/bold green]")
    try:
        xAlInAs_start_all()
    except KeyboardInterrupt:
        console.print("[yellow]Stopped by user.[/yellow]")
        os._exit(0)
    except Exception:
        traceback.print_exc()

    console.print("[bold cyan]Main loop alive - Ctrl+C to stop[/bold cyan]")
    while True:
        try:
            time.sleep(60)
        except KeyboardInterrupt:
            console.print("[yellow]Stopped by user.[/yellow]")
            os._exit(0)
        except Exception:
            time.sleep(5)
