#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
APICloud 资源解密 —— 方案 A：GitHub Actions 暴力搜密钥
用法：  python decrypt.py app.ipa
输出：  decrypted/           解密后的明文 js/css/html（保持原目录结构）
        decrypted/_key.txt   命中的密钥 / RC4 类型 / 得分
"""
import os
import sys
import re
import time
import zipfile

APP_NAME       = "UZApp"
MAX_CANDIDATES = 200000
SAMPLE_BYTES   = 128
MAX_STRINGS    = 400000
TENS_LIMIT     = 900
TARGET_EXTS    = (".js", ".css", ".html", ".htm")
STR_RE         = re.compile(rb"[\x20-\x7e]{4,}")

KEYWORDS = {
    b"function": 40, b"var": 20, b"return": 20, b"this": 10,
    b"document": 15, b"window": 15, b"apiready": 30, b"$api": 20,
    b"<script": 30, b"<div": 10, b"{": 3, b"}": 3, b"(": 2,
    b")": 2, b";": 2, b"=": 2, b"if": 5, b"for": 5,
}


def rc4(data, key, state=256):
    if not key:
        return bytes(len(data))
    S = list(range(state))
    j = 0
    kl = len(key)
    for i in range(state):
        j = (j + S[i] + key[i % kl]) % state
        S[i], S[j] = S[j], S[i]
    out = bytearray(len(data))
    i = 0
    j = 0
    for n in range(len(data)):
        i = (i + 1) % state
        j = (j + S[i]) % state
        S[i], S[j] = S[j], S[i]
        out[n] = data[n] ^ S[(S[i] + S[j]) % state]
    return bytes(out)


def js_score(data):
    text = data.decode("latin-1", "replace")
    n = len(text) or 1
    printable = sum(1 for ch in text if 32 <= ord(ch) < 127 or ch in "\r\n\t")
    score = int(printable / n * 300)
    for kw, w in KEYWORDS.items():
        score += text.count(kw.decode("latin-1")) * w
    nonascii = sum(1 for ch in text if ord(ch) > 127)
    score -= int(nonascii / n * 200)
    return score, ("function" in text), ("var" in text)


def iter_strings(blob):
    for m in STR_RE.finditer(blob):
        s = m.group(0)
        if len(s) <= 4096:
            yield s
        else:
            for i in range(0, len(s), 4096):
                yield s[i:i + 4096]


def gen_candidates(strings, extra=()):
    seen = set()
    cands = []

    def add(k):
        if len(k) == 20 and k not in seen:
            seen.add(k)
            cands.append(k)
            return True
        return False

    for s in strings:
        if len(s) == 20:
            add(s)

    for s in strings:
        if len(s) > 20:
            for i in range(len(s) - 19):
                add(s[i:i + 20])
                if len(cands) >= MAX_CANDIDATES:
                    return cands

    tens = []
    seen10 = set()
    for s in strings:
        if len(s) >= 10:
            for i in range(min(len(s) - 9, 64)):
                t = s[i:i + 10]
                if t not in seen10:
                    seen10.add(t)
                    tens.append(t)
    if len(tens) > TENS_LIMIT:
        tens = tens[:TENS_LIMIT]
    for a in tens:
        for b in tens:
            add(a + b)
            if len(cands) >= MAX_CANDIDATES:
                return cands

    for k in extra:
        if isinstance(k, str):
            k = k.encode("latin-1", "ignore")
        add(k)

    return cands


def find_app_dir(root):
    for dirpath, dirnames, filenames in os.walk(root):
        if os.path.basename(dirpath) == APP_NAME + ".app":
            return dirpath
    return None


def pick_binary(app_dir):
    cand = os.path.join(app_dir, APP_NAME)
    if os.path.isfile(cand):
        return cand
    biggest = None
    biggest_size = -1
    for dirpath, dirnames, filenames in os.walk(app_dir):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            if sz > biggest_size:
                biggest_size = sz
                biggest = p
    return biggest


def collect_resources(app_dir):
    files = []
    for dirpath, dirnames, filenames in os.walk(app_dir):
        for fn in filenames:
            if fn.lower().endswith(TARGET_EXTS):
                files.append(os.path.join(dirpath, fn))
    return files


def looks_encrypted(path):
    try:
        with open(path, "rb") as f:
            data = f.read(4096)
    except OSError:
        return False
    if not data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data) < 0.85


def main():
    ipa = sys.argv[1] if len(sys.argv) > 1 else None
    if not ipa:
        for f in os.listdir("."):
            if f.lower().endswith(".ipa"):
                ipa = f
                break
    if not ipa or not os.path.exists(ipa):
        print("[!] 找不到 IPA，用法：python decrypt.py app.ipa")
        sys.exit(1)

    print("[*] IPA =", ipa)
    work = "work"
    if os.path.isdir(work):
        import shutil
        shutil.rmtree(work)
    os.makedirs(work, exist_ok=True)
    print("[*] 解压中 ...")
    with zipfile.ZipFile(ipa) as z:
        z.extractall(work)

    app_dir = find_app_dir(work)
    if not app_dir:
        print("[!] 没找到 Payload/*.app 目录，检查这是不是一个 IPA")
        sys.exit(1)
    print("[*] App 目录 =", app_dir)

    binary = pick_binary(app_dir)
    if not binary:
        print("[!] 没找到主二进制")
        sys.exit(1)
    print("[*] 主二进制 =", binary, "(%d bytes)" % os.path.getsize(binary))

    resources = collect_resources(app_dir)
    enc_files = [p for p in resources if looks_encrypted(p)]
    print("[*] 资源文件 %d 个，其中疑似加密 %d 个" % (len(resources), len(enc_files)))
    if not enc_files:
        print("[!] 没有发现加密资源，可能本包没勾选加密，直接看 work/ 里的原文件即可。")
        return

    def sort_key(p):
        low = p.lower()
        pr = 0 if low.endswith(".js") else (1 if low.endswith(".html") else 2)
        return (pr, -os.path.getsize(p))

    enc_files.sort(key=sort_key)
    sample_path = enc_files[0]
    with open(sample_path, "rb") as f:
        sample_full = f.read()
    sample = sample_full[:SAMPLE_BYTES]
    print("[*] 打分样本 =", sample_path)

    with open(binary, "rb") as f:
        blob = f.read()
    strings = []
    for s in iter_strings(blob):
        strings.append(s)
        if len(strings) >= MAX_STRINGS:
            break
    print("[*] 抽取字符串 %d 条" % len(strings))

    extra = []
    for p in resources:
        if p.lower().endswith((".properties", ".json")):
            try:
                with open(p, "rb") as f:
                    txt = f.read(200000).decode("latin-1", "replace")
            except OSError:
                continue
            m = re.search(r"cloudKey[^A-Za-z0-9]{0,4}([A-Za-z0-9]{10,40})", txt, re.I)
            if m:
                ck = m.group(1)
                s10 = "".join(ck[i:i + 2] for i in range(0, len(ck), 4))
                if len(s10) >= 10:
                    extra.append(s10[:10])

    cands = gen_candidates(strings, extra)
    print("[*] 候选密钥 %d 个，开始暴力解密（两种 RC4）..." % len(cands))

    best_score = -10 ** 9
    best_key = None
    best_state = 256
    found = False
    t0 = time.time()

    for n, key in enumerate(cands):
        for state in (256, 20):
            dec = rc4(sample, key, state)
            score, hf, hv = js_score(dec)
            if score > best_score + 30 or (score >= 400 and hf and hv and score > best_score):
                best_score = score
                best_key = key
                best_state = state
                print("    [+] score=%d state=%d key=%r has_function=%s has_var=%s"
                      % (score, state, key, hf, hv))
            elif score > best_score:
                best_score = score
                best_key = key
                best_state = state
            if score >= 400 and hf and hv:
                print("[✓] 命中！score=%d state=%d key=%r" % (score, state, key))
                found = True
                break
        if found:
            break
        if n and n % 20000 == 0:
            print("    ...已试 %d / %d，用时 %.1fs，best=%d" % (n, len(cands), time.time() - t0, best_score))

    print("[*] 暴力搜索完成，用时 %.1fs" % (time.time() - t0))
    print("[*] 最佳结果：score=%d state=%d key=%r" % (best_score, best_state, best_key))

    if best_key is None or best_score < 200:
        print("[!] 没找到像样的密钥（best<200）。说明密钥可能不是静态字符串，需改用方案 B。")
        out_dir = "decrypted"
        os.makedirs(out_dir, exist_ok=True)
        if best_key is not None:
            with open(os.path.join(out_dir, "_best_sample_try.bin"), "wb") as f:
                f.write(rc4(sample_full, best_key, best_state))
        return

    out_dir = "decrypted"
    os.makedirs(out_dir, exist_ok=True)
    ok = 0
    for p in enc_files:
        rel = os.path.relpath(p, app_dir)
        try:
            with open(p, "rb") as f:
                raw = f.read()
        except OSError:
            continue
        dec = rc4(raw, best_key, best_state)
        outp = os.path.join(out_dir, rel)
        os.makedirs(os.path.dirname(outp), exist_ok=True)
        with open(outp, "wb") as f:
            f.write(dec)
        ok += 1
    print("[✓] 已解密 %d 个文件 -> %s/" % (ok, out_dir))

    with open(os.path.join(out_dir, "_key.txt"), "w", encoding="utf-8") as f:
        f.write("key_hex = %s\n" % best_key.hex())
        f.write("key_raw = %r\n" % best_key)
        f.write("rc4_state = %d\n" % best_state)
        f.write("score = %d\n" % best_score)
    print("[*] 密钥已记录到 decrypted/_key.txt")


if __name__ == "__main__":
    main()