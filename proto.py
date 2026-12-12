# -*- coding: utf-8 -*-
"""التشفير + بروتوبف + حزم الشات + قراءة الفارنت (مدموجة: encrypt / proto / chat_proto / voice)"""
import struct
import random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# ── encrypt ──
HELLX_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
HELLX_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
def HELLXenc_aes(hex_data):
    cipher = AES.new(HELLX_KEY, AES.MODE_CBC, HELLX_IV)
    return cipher.encrypt(pad(bytes.fromhex(hex_data), AES.block_size)).hex()
def HELLXdec_aes(hex_data):
    cipher = AES.new(HELLX_KEY, AES.MODE_CBC, HELLX_IV)
    return unpad(cipher.decrypt(bytes.fromhex(hex_data)), AES.block_size).hex()
def HELLXenc_packet(hex_data, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(bytes.fromhex(hex_data), 16)).hex()
def HELLXdec_packet(hex_data, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(bytes.fromhex(hex_data)), 16).hex()


# ── proto ──
def HELLXenc_varint(n):
    if n < 0: return b''
    h = []
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        h.append(b)
        if not n:
            break
    return bytes(h)
def HELLXdec_varint(data, pos):
    res, shift = 0, 0
    while pos < len(data):
        b = data[pos]
        res |= (b & 0x7f) << shift
        pos += 1
        if not (b & 0x80):
            return res, pos
        shift += 7
    return 0, pos
def HELLXenc_uid(uid):
    uid_int = int(uid)
    e = []
    while uid_int:
        e.append((uid_int & 0x7F) | (0x80 if uid_int > 0x7F else 0))
        uid_int >>= 7
    return bytes(e).hex()
def HELLXcreate_variant(field_number, value):
    field_header = (field_number << 3) | 0
    return HELLXenc_varint(field_header) + HELLXenc_varint(value)
def HELLXcreate_length(field_number, value):
    field_header = (field_number << 3) | 2
    encoded_value = value.encode('utf-8') if isinstance(value, str) else value
    return HELLXenc_varint(field_header) + HELLXenc_varint(len(encoded_value)) + encoded_value
def HELLXcreate_proto(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    nested_packet = HELLXcreate_proto(item)
                    packet.extend(HELLXcreate_length(field, nested_packet))
                elif isinstance(item, int):
                    packet.extend(HELLXcreate_variant(field, item))
                elif isinstance(item, (str, bytes)):
                    packet.extend(HELLXcreate_length(field, item))
        elif isinstance(value, dict):
            nested_packet = HELLXcreate_proto(value)
            packet.extend(HELLXcreate_length(field, nested_packet))
        elif isinstance(value, int):
            packet.extend(HELLXcreate_variant(field, value))
        elif isinstance(value, (str, bytes)):
            packet.extend(HELLXcreate_length(field, value))
    return bytes(packet)
def HELLXdecode_proto(data):
    res_d = {}
    pos = 0
    while pos < len(data):
        try:
            tag, pos = HELLXdec_varint(data, pos)
            if tag == 0: break
            field_num = tag >> 3
            wire_type = tag & 0x07
            key = str(field_num)
            val = None
            if wire_type == 0:
                val, pos = HELLXdec_varint(data, pos)
            elif wire_type == 1:
                val = data[pos:pos+8].hex()
                pos += 8
            elif wire_type == 2:
                length, pos = HELLXdec_varint(data, pos)
                chunk = data[pos:pos+length]
                pos += length
                try:
                    s = chunk.decode('utf-8')
                    if all(32 <= ord(c) <= 126 or ord(c) > 160 for c in s):
                        val = s.strip()
                    else:
                        raise Exception
                except:
                    inner = HELLXdecode_proto(chunk)
                    val = inner if inner else chunk.hex()
            elif wire_type == 5:
                val = data[pos:pos+4].hex()
                pos += 4
            else:
                pos += 1
                continue
            if val is not None:
                if key in res_d:
                    if not isinstance(res_d[key], list):
                        res_d[key] = [res_d[key]]
                    res_d[key].append(val)
                else:
                    res_d[key] = val
        except Exception:
            break
    return res_d
def HELLXgenerate_packet_plain(proto_hex, opcode) -> bytes:
    payload = bytes.fromhex(proto_hex)
    length = len(payload)
    length_hex = hex(length)[2:].zfill(2)
    if len(length_hex) == 2: header = opcode + "000000" + length_hex
    elif len(length_hex) == 3: header = opcode + "00000" + length_hex
    elif len(length_hex) == 4: header = opcode + "0000" + length_hex
    elif len(length_hex) == 5: header = opcode + "000" + length_hex
    else: header = opcode + length_hex
    return bytes.fromhex(header) + payload
def HELLXgenerate_packet(proto_hex, opcode, key, iv):
    encrypted_payload = HELLXenc_packet(proto_hex, key, iv)
    length = len(encrypted_payload) // 2
    length_hex = hex(length)[2:].zfill(2)
    if len(length_hex) == 2: header = opcode + "000000" + length_hex
    elif len(length_hex) == 3: header = opcode + "00000" + length_hex
    elif len(length_hex) == 4: header = opcode + "0000" + length_hex
    elif len(length_hex) == 5: header = opcode + "000" + length_hex
    else: header = opcode + length_hex
    return bytes.fromhex(header + encrypted_payload)


# ── chat_proto ──

def HELLXbuild_auth_startup(uid, token, timestamp, key, iv):
    uid_hex = hex(int(uid))[2:]
    uid_length = len(uid_hex)
    r = hex(timestamp)
    f = str(r)[2:]
    if len(f) == 1:
        f = "0" + f
    encrypted_timestamp = f
    encrypted_account_token = token.encode().hex()
    encrypted_packet = HELLXenc_packet(encrypted_account_token, key, iv)
    length_val = len(encrypted_packet) // 2
    length_hex = hex(length_val)[2:].zfill(4)
    if uid_length == 9:
        headers = '0000000'
    elif uid_length == 8:
        headers = '00000000'
    elif uid_length == 10:
        headers = '000000'
    elif uid_length == 7:
        headers = '000000000'
    else:
        headers = '0000000'
    return f"0115{headers}{uid_hex}{encrypted_timestamp}0000{length_hex}{encrypted_packet}"

def HELLXbuild_chat_auth(uid: int, region_id, key, iv) -> bytes:
    # fields = {
    #     1: 3,
    #     2: {
    #         1: uid,
    #         3: "en",
    #         4: str(region_id),
    #     }
    # }
    fields = {1: 3, 2: {1: int(uid), 3: 'en', 4: str(region_id)}}
    proto_hex = HELLXcreate_proto(fields).hex()
    return HELLXgenerate_packet(proto_hex, '1215', key, iv)

async def get_randm_avatar():
    avatars = [902000068, 902000016, 902000011, 902000084, 902000085, 902000087, 902000106, 902045016]
    return random.choice(avatars)

async def HELLXbuild_chat_message(uid: int, owner_uid: int, message: str, timestamp: int, key, iv, name: str = "Bot") -> bytes:
    fields = {
        1: 1,
        2: {
            1: uid,
            2: owner_uid,
            4: message,
            5: timestamp,
            7: 6,
            9: {
                1: name,
                2: await get_randm_avatar(),
                3: 901000029,
                4: 330,
                5: 801043518,
                7: 2,
                10: 1,
                12: 0,
                13: {
                    1: 2,
                },
                13: "",
                14: {
                    1: uid,
                    2: 8,
                    3: "\u0010\u0015\b\n\u000b\u0013\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006",
                }
            },
            10: "en",
            13: {3: 1},
            14: "",
        }
    }
    proto_hex = HELLXcreate_proto(fields).hex()
    return HELLXgenerate_packet(proto_hex, '1215', key, iv)


# ── voice ──
def _read_varint(data, pos):
    return HELLXdec_varint(data, pos)
def _try_read_string_field(data, pos, expected_field_num):
    if pos >= len(data):
        return None, pos
    tag_byte, p = _read_varint(data, pos)
    fn = tag_byte >> 3
    wt = tag_byte & 0x7
    if fn != expected_field_num or wt != 2:
        return None, pos
    if p >= len(data):
        return None, pos
    length, p = _read_varint(data, p)
    if length <= 0 or p + length > len(data):
        return None, pos
    raw = data[p:p + length]
    try:
        return raw.decode('utf-8'), p + length
    except Exception:
        return None, pos
def _scan_idc_entries(data):
    entries = []
    seen_ipports = set()
    pos = 0
    while pos < len(data) - 6:
        if data[pos] != 0x0a:
            pos += 1
            continue
        region, p2 = _try_read_string_field(data, pos, 1)
        if region is None or not region.isalpha() or len(region) < 2:
            pos += 1
            continue
        idc_name, p3 = _try_read_string_field(data, p2, 2)
        if idc_name is None or len(idc_name) < 2:
            pos += 1
            continue
        ip_port, p4 = _try_read_string_field(data, p3, 3)
        if ip_port is None or ':' not in ip_port:
            pos += 1
            continue
        parts = ip_port.split(':')
        if len(parts) != 2 or not parts[1].isdigit():
            pos += 1
            continue
        if ip_port not in seen_ipports:
            seen_ipports.add(ip_port)
            entries.append({"region": region, "idc": idc_name, "ip_port": ip_port})
        pos = p4
    return entries
def _scan_field10_chunks(data, seen_offsets=None):
    if seen_offsets is None:
        seen_offsets = set()
    FIELD_10_TAG = 0x52
    results = []
    pos = 0
    while pos < len(data):
        if data[pos] != FIELD_10_TAG:
            pos += 1
            continue
        try:
            length, data_start = _read_varint(data, pos + 1)
        except Exception:
            pos += 1
            continue
        if length <= 0 or data_start + length > len(data):
            pos += 1
            continue
        chunk = data[data_start:data_start + length]
        end_pos = data_start + length
        abs_key = (pos, end_pos)
        if abs_key not in seen_offsets:
            seen_offsets.add(abs_key)
            results.append(chunk)
            nested = _scan_field10_chunks(chunk, seen_offsets)
            results.extend(nested)
        pos = end_pos
    return results
def _decode_idc_message(chunk):
    fields = {}
    pos = 0
    while pos < len(chunk):
        try:
            tag_byte, pos = _read_varint(chunk, pos)
            fn = tag_byte >> 3
            wt = tag_byte & 0x7
            if fn == 0 or wt not in (0, 1, 2, 5):
                break
            if wt == 0:
                val, pos = _read_varint(chunk, pos)
                fields[fn] = val
            elif wt == 2:
                length, pos = _read_varint(chunk, pos)
                raw_val = chunk[pos:pos + length]
                pos += length
                try:
                    fields[fn] = raw_val.decode('utf-8')
                except Exception:
                    fields[fn] = raw_val
            elif wt == 1:
                pos += 8
            elif wt == 5:
                pos += 4
        except Exception:
            break
    if 1 in fields and 2 in fields and 3 in fields:
        region  = fields[1] if isinstance(fields[1], str) else None
        idc_name = fields[2] if isinstance(fields[2], str) else None
        ip_port  = fields[3] if isinstance(fields[3], str) else None
        if region and idc_name and ip_port and ':' in ip_port:
            return {"region": region, "idc": idc_name, "ip_port": ip_port}
    return None
def _extract_webrtc_block(chunk):
    for marker in (b'ff.sdk.grtc', b'ff.rtc.grtc', b'ff.dr.grtc'):
        idx = chunk.find(marker)
        if idx != -1:
            break
    else:
        idx = chunk.find(b'garenanow')
        if idx == -1:
            return None
        while idx > 0 and chunk[idx - 1] in b'abcdefghijklmnopqrstuvwxyz0123456789.-':
            idx -= 1
    ALLOWED = set(b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-;,_/')
    end = idx
    while end < len(chunk) and chunk[end] in ALLOWED:
        end += 1
    block_str = chunk[idx:end].decode('utf-8', errors='ignore')
    raw_parts = []
    for seg in block_str.split(';'):
        for sub in seg.split(','):
            p = sub.strip()
            if p:
                raw_parts.append(p)
    domains = [p for p in raw_parts if 'garenanow' in p or 'grtc' in p]
    def is_valid_ip(s):
        segs = s.split('.')
        if len(segs) != 4:
            return False
        return all(seg.isdigit() and 0 <= int(seg) <= 255 for seg in segs)
    ips = [p for p in raw_parts if p not in domains and is_valid_ip(p)]
    if not domains and not ips:
        return None
    return {"description": "WebRTC Fallback", "domains": domains, "ips": ips}
def HELLXextract_garena_voice_data(raw_bytes):
    result = {"idc_servers": [], "webrtc": None}
    seen_ipports = set()
    webrtc_added = False
    all_chunks = _scan_field10_chunks(raw_bytes)
    for chunk in all_chunks:
        idc = _decode_idc_message(chunk)
        if idc is not None:
            if idc['ip_port'] not in seen_ipports:
                seen_ipports.add(idc['ip_port'])
                result["idc_servers"].append(idc)
            continue
        if not webrtc_added and (b'ff.rtc.grtc' in chunk or b'garenanow' in chunk):
            webrtc = _extract_webrtc_block(chunk)
            if webrtc:
                result["webrtc"] = webrtc
                webrtc_added = True
    if not result["idc_servers"]:
        for entry in _scan_idc_entries(raw_bytes):
            if entry['ip_port'] not in seen_ipports:
                seen_ipports.add(entry['ip_port'])
                result["idc_servers"].append(entry)
    return result
def HELLXextract_voice_from_tcp(data):
    results = []
    seen = set()
    i = 0
    while i < len(data) - 7:
        if data[i:i+1].isdigit():
            j = i
            while j < len(data) and (data[j:j+1].isdigit() or data[j:j+1] == b'.'):
                j += 1
            candidate = data[i:j].decode('utf-8', errors='ignore')
            parts = candidate.split('.')
            if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                if parts[0] not in ('0', '1') and candidate not in seen:
                    seen.add(candidate)
                    results.append(candidate)
            i = j
        else:
            i += 1
    return results

