# -*- coding: utf-8 -*-
"""
LogAnalyzer — 基站日志单标签丢包分析（GUI）
====================================================
功能：选日志目录 → 填标签号（自动带出应收速率，可改）→ 开始分析
      → 导出 HTML / CSV 报表。一次只分析一个标签。

日志格式（自动识别，同一目录可混放）：
  - 老格式 PARTNO_YYYYMMDD_HH.log：行含 " RX 3E xx A1 ... 3F"；
    基站号/小时从文件名取，一文件一基站一小时。PARTNO 也可为 COM19 等串口名。
  - 串口格式 COMxx_YYYYMMDD_HH.log：一行一个标签块 "ble rcv: tag4 seq kind 3字节 rssi"；
    时间戳后可为明文 "ble rcv: ..."，也可为 ASCII hex（解码后同明文）；
    基站号取文件名里的 COM 名，只取 ble rcv 行，其它混放行不计。
  - 新格式 YYYY-MM-DD.log[.N] 轮转日志：时间戳独立成行、hex 用 '-' 分隔；
    只取「原始报文」行（「AP设备A1包数据」是同帧重复记录、「推送数据包」
    是转发给引擎的变形帧，均不计）；基站号取帧内 A1 后 4 字节，
    小时从时间戳取，同一 (基站,小时) 跨多个轮转文件合并后再展开 seq。

标签输入：支持 "55 20 03 57"、"55200357"、"55-20-03-57"，
          以及已知标签简写 "55" / "53"；其它标签需手动填每秒应收数换算的每小时应收数。

口径（与参考脚本 verify_9src_loss_55_combined.py 一致，不放宽）：
  - 只检测填入的那一个标签；其它标签不参与、不展示。
  - 不满 1 小时的日志段整段剔除，不参与分析。
  - 应收按该标签固定速率 × 60 分钟（完整小时段）：
      55 20 03 57 = 960/小时（kind0 900 + kind6 60，分列展示）；
      53 01 16 51 = 900/小时；
      其它标签 = 用户填入的每小时应收数。
  - 实收 = seq 展开去重后对应 kind 的包数（delta=(s-prev)%256，1<=delta<=128
    前进 delta，>128 回绕按 +1，delta=0 重复去重）。
  - 缺失 = 应收 - 实收；丢包率 = 缺失 / 应收。
  - 每个基站、每个小时日志各算各的，不跨站合并/去重。全网口径。
  - 多端互补（可选视图）：各端按 (圈号, seq) 绝对键并集，同一空口包任一端收到
    即算收到。55 按并集后 kind 多数投票分 00/06，对比固定 900/60；
    53 用并集键数对比固定 900/h。互补丢包率反映标签是否真丢，单端缺口多为
    分集接收差异。
"""
import os, re, sys, csv, glob, html, math, datetime as dt, collections
import threading, queue, json, subprocess, tempfile, concurrent.futures
import urllib.request, urllib.error
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# ---- 自动更新配置 ----
# 发布新版：在 GitHub 仓库建 Release，tag 用 v<版本号>，把一个 .exe 作为附件上传。
# 如果要换专用仓库，只改 UPDATE_REPO 一处即可。
VERSION = '1.0.5'
UPDATE_REPO = 'WuJaw/LogAnalyzer'
UPDATE_API = 'https://api.github.com/repos/%s/releases/latest' % UPDATE_REPO
# 国内加速镜像：前缀 + 原始 release URL。按顺序尝试，失败自动切下一个，最后回退 GitHub 原地址。
# 镜像是第三方服务，可能失效；校验 PE 头 + 大小，防止错误页/旧文件被当成新版本。
UPDATE_MIRRORS = (
    'https://gh-proxy.com/',
    'https://ghfast.top/',
)

T55 = '55 20 03 57'
T53 = '53 01 16 51'
# 已知标签默认配置：rate=每小时应收总数；55 额外分 kind0(900)/kind6(60)
DEFAULT_RATES = {
    T55: dict(label='55', rate=960, split=True),
    T53: dict(label='53', rate=900),
}
SHORT_TAG = {'55': T55, '53': T53}
TS = re.compile(r'^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\.(\d{3})')
# 老格式文件名前缀可以是数字基站号，也可以是串口名（COM19 等）；
# 同一目录混放两类日志时都能识别，前缀原样作为基站名。
FN = re.compile(r'^([A-Za-z0-9]+)_(\d{8})_(\d{2})\.log$')
# 新格式（轮转日志）：时间戳独立成行、hex 用 '-' 分隔。
# 文件名只有日期：2026-12-08.log / 2026-12-08.log.12（数字越大越旧）
TS2_PREFIX = '【日志时间】：'
TS2 = re.compile(r'【日志时间】：(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2}),(\d{3})')
FN2 = re.compile(r'^(\d{4})-(\d{2})-(\d{2})\.log(?:\.(\d+))?$')
# 只取「原始报文」行；「AP设备A1包数据」是同一帧的重复记录，
# 「推送数据包」是转发给定位引擎的变形帧，均不计入。
RX2 = re.compile(r'原始报文:([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2})+)')
# TCP 黏包：同一行可能连着多帧，按 "3E xx A1" 帧头拆分（口径同参考脚本）
FRAME_SPLIT = re.compile(r'(?=3E\s+[0-9A-Fa-f]{2}\s+A1\s)')

if getattr(sys, 'frozen', False):
    BASE = os.path.dirname(sys.executable)
else:
    BASE = os.path.dirname(os.path.abspath(__file__))


def i8(v):
    return v - 256 if v >= 128 else v


def make_cfg(tag_text, rate_text=None):
    """解析标签号输入，返回单标签配置 dict。
    输入支持：55 20 03 57 / 55200357 / 55-20-03-57 / 简写 55、53。
    已知标签自动带出默认应收速率；其它标签必须填 rate_text（每小时应收数）。
    """
    s = (tag_text or '').strip().upper().replace('-', ' ').replace(',', ' ').replace('，', ' ')
    parts = s.split()
    hexchars = '0123456789ABCDEF'
    if len(parts) == 1:
        h = parts[0]
        if len(h) == 8 and all(c in hexchars for c in h):
            parts = [h[0:2], h[2:4], h[4:6], h[6:8]]
        elif h in SHORT_TAG:
            parts = SHORT_TAG[h].split()
    if len(parts) != 4 or any(len(p) != 2 or any(c not in hexchars for c in p) for p in parts):
        raise ValueError('标签号格式不对。示例：55 20 03 57、55200357、55。')
    tag = ' '.join(parts)
    cfg = dict(DEFAULT_RATES.get(tag, {}))
    cfg['tag'] = tag
    cfg['label'] = cfg.get('label', parts[0])

    if rate_text is not None and str(rate_text).strip():
        try:
            cfg['rate'] = int(str(rate_text).strip())
        except ValueError:
            raise ValueError('每小时应收包数必须是整数。')
    if cfg.get('rate') is None:
        raise ValueError('标签 %s 没有预设速率，请在「应收/小时」填入该标签每小时应收包数。' % tag)
    if cfg['rate'] <= 0:
        raise ValueError('每小时应收包数必须大于 0。')
    if cfg.get('split'):
        # 55：按 900:60 比例拆分；改了总速率也按比例重算
        cfg['rate0'] = int(round(cfg['rate'] * 900.0 / 960.0))
        cfg['rate6'] = cfg['rate'] - cfg['rate0']
    return cfg


def find_logs(root):
    """返回 [(station, period, path)]；period=YYYYMMDD_HH。

    递归扫描 root 及其所有子目录里的 .log，兼容两种格式：
      - 老格式 PARTNO_YYYYMMDD_HH.log：station/period 从文件名取，同一
        (基站,时段) 只取一份，避免平铺与子目录重复计数。
      - 新格式 YYYY-MM-DD.log[.N] 轮转日志：station 在帧内、period 在时间
        戳里，文件名无法判断，返回 (None, None, path)，由 parse_new_file 处理。
    """
    out = []
    seen = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            m = FN.match(name)
            if m:
                station, period = m.group(1), m.group(2) + '_' + m.group(3)
                key = (station, period)
                if key in seen:
                    continue
                seen.add(key)
                out.append((station, period, path))
            elif FN2.match(name):
                out.append((None, None, path))
    return sorted(out, key=lambda x: (x[1] or '', x[0] or '', x[2]))


def _new_period(g):
    """TS2 时间元组 → YYYYMMDD_HH。"""
    return '%04d%02d%02d_%02d' % (g[0], g[1], g[2], g[3])


def _period_range(period):
    """period → (起, 止)。支持单小时字符串或 (起, 止) 元组，None 表示不限。"""
    if not period:
        return None, None
    if isinstance(period, (tuple, list)):
        a = period[0] if len(period) > 0 else None
        b = period[1] if len(period) > 1 else None
        return (a or None), (b or None)
    return period, period


def _in_period(per, start, end):
    """时段 YYYYMMDD_HH 是否落在闭区间 [start, end]（字典序即时间序）。"""
    return bool(per) and (not start or per >= start) and (not end or per <= end)


_PERIOD_CACHE = {}


def _edge_period(path, tail=False):
    """只读文件开头或结尾的一小段，返回其中首个/末个时间戳的 period。

    用 seek 读尾部，绝不把上 GB 的轮转日志整篇读进内存。
    """
    CHUNK = 65536
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            if tail:
                f.seek(max(0, size - CHUNK))
                data = f.read()
            else:
                data = f.read(CHUNK)
    except OSError:
        return None
    txt = data.decode('utf-8', 'replace')
    hits = TS2.findall(txt)
    if not hits:
        return None
    g = [int(x) for x in (hits[-1] if tail else hits[0])]
    try:
        return _new_period(g)
    except Exception:
        return None


def _fill_hours(a, b):
    """period YYYYMMDD_HH 闭区间逐小时补全。"""
    if not a or not b:
        return set()
    try:
        t0 = dt.datetime.strptime(a, '%Y%m%d_%H')
        t1 = dt.datetime.strptime(b, '%Y%m%d_%H')
    except ValueError:
        return {a, b}
    if t1 < t0:
        t0, t1 = t1, t0
    out = set()
    cur = t0
    while cur <= t1:
        out.add(cur.strftime('%Y%m%d_%H'))
        cur += dt.timedelta(hours=1)
    return out


def scan_periods(root):
    """列出目录下所有可用小时（快）。

    - 老格式/COM：文件名自带时段，直接取，不读内容。
    - 新格式 YYYY-MM-DD.log[.N]：文件名无小时，按修改时间排序后只读
      首尾两个文件的头尾各 64KB 拿时间戳，中间小时补全。不再逐行扫全文件。
    """
    pers, newfiles = set(), []
    for st, per, path in find_logs(root):
        if per:
            pers.add(per)
        else:
            newfiles.append(path)
    if not newfiles:
        return sorted(pers)

    # 按修改时间排序；mtime 相同（解压/拷贝）时退化为文件名序
    newfiles = sorted(newfiles, key=lambda p: (os.path.getmtime(p), p))
    first, last = newfiles[0], newfiles[-1]
    key = (root, first, os.path.getmtime(first), last, os.path.getmtime(last))
    cached = _PERIOD_CACHE.get(key)
    if cached is None:
        p_start = _edge_period(first, tail=False) or _edge_period(first, tail=True)
        p_end = _edge_period(last, tail=True) or _edge_period(last, tail=False)
        cached = _fill_hours(p_start, p_end)
        _PERIOD_CACHE[key] = cached
    return sorted(pers | cached)


# 串口日志：时间戳后是标签块，一行一个。两种编码都兼容：
#   A) 明文：[2026/12/9 11:00:01.241] ble rcv: 55 20 03 57 51 00 00 00 00 C1
#   B) ASCII hex：[2026/12/8 15:11:52.211] 62 6c 65 ...（解码后同 A）
TS_COM = re.compile(r'^\[(\d{4})/(\d{1,2})/(\d{1,2}) (\d{1,2}):(\d{1,2}):(\d{1,2})\.(\d{3})\]')
COM_PREFIX = 'ble rcv:'


def parse_com_file(path, tag):
    """串口日志：只取「ble rcv:」行里的目标标签块，兼容明文与 ASCII hex 两种编码。
    块结构 = tag4 + seq + kind + 3 字节 + rssi（10 字节），与 A1 帧内 tag 块一致。
    返回结构与 parse_file 相同。"""
    rows = collections.defaultdict(list)
    want = [int(x, 16) for x in tag.split()]
    tmin = tmax = None
    nline = nframe = nbad = 0
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            nline += 1
            m = TS_COM.match(line)
            if not m:
                continue
            g = [int(x) for x in m.groups()]
            try:
                t = dt.datetime(g[0], g[1], g[2], g[3], g[4], g[5], g[6] * 1000)
            except ValueError:
                nbad += 1
                continue
            tmin = t if tmin is None or t < tmin else tmin
            tmax = t if tmax is None or t > tmax else tmax
            body = line[m.end():].strip()
            toks = body.split()
            hx = None
            if body.startswith(COM_PREFIX):
                hx = body[len(COM_PREFIX):].split()   # 明文 ble rcv: ...
            else:
                # ASCII hex 编码整行：62 6c 65 ... 3a 20 55 20 ... → "ble rcv: 55 20 ..."
                try:
                    dec = bytes(int(x, 16) for x in toks
                                if len(x) == 2).decode('ascii', 'replace')
                except ValueError:
                    dec = ''
                if dec.startswith(COM_PREFIX):
                    hx = dec[len(COM_PREFIX):].split()
                else:
                    # 裸 hex 行（COM5 等）：时间戳后直接就是标签块，无 ble rcv: 前缀
                    hx = toks
                    if len(hx) < 10 or any(len(x) != 2 for x in hx[:4]):
                        continue       # 非 hex 的状态/数值行不计
            if len(hx) < 10:
                nbad += 1
                continue
            try:
                if [int(x, 16) for x in hx[:4]] != want:
                    continue
                seq, kind, rssi = int(hx[4], 16), int(hx[5], 16), i8(int(hx[9], 16))
            except ValueError:
                nbad += 1
                continue
            nframe += 1
            rows[tag].append((t, seq, kind, rssi))
    return rows, dict(nline=nline, nframe=nframe, nbad=nbad, tmin=tmin, tmax=tmax)


def parse_file(path, tag):
    """返回 {tag: [(t, seq, kind, rssi), ...]}, meta；只统计传入的单个标签"""
    rows = collections.defaultdict(list)
    want = [int(x, 16) for x in tag.split()]
    tmin = tmax = None
    nline = nframe = nbad = 0
    # 日志行有 1300 token 上限：帧会被截断、续帧落到下一 RX 行开头。
    # carry 保存行尾未完成的帧（含帧头），等下一 RX 行拼接后一起解析。
    carry, carry_t = '', None
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            nline += 1
            mm = TS.match(line)
            if not mm:
                continue
            g = [int(x) for x in mm.groups()]
            t = dt.datetime(g[0], g[1], g[2], g[3], g[4], g[5], g[6] * 1000)
            tmin = t if tmin is None or t < tmin else tmin
            tmax = t if tmax is None or t > tmax else tmax
            if ' RX ' not in line:
                continue
            body = line.split(' RX ', 1)[1].strip()
            t_use = t
            if carry:
                body = carry + ' ' + body
                t_use = carry_t or t
                carry, carry_t = '', None
            # TCP 黏包：同一行可能连着多帧，按帧头拆开逐帧处理；
            # 行尾未完成帧（帧头合法但 token 不足）缓存到 carry，等下一行续帧。
            parts = FRAME_SPLIT.split(body)
            for pi, part in enumerate(parts):
                if not part.strip():
                    continue
                tk = part.split()
                # 未完成的截断帧：帧头 3E xx A1 合法，但声明长度 > 实际 token
                if len(tk) >= 3 and tk[0] == '3E' and tk[2] == 'A1':
                    try:
                        need = int(tk[1], 16) + 2
                    except ValueError:
                        need = 0
                    if need and len(tk) < need:
                        if pi == len(parts) - 1:
                            carry, carry_t = part.strip(), t_use
                        else:
                            nbad += 1
                        continue
                if len(tk) < 25 or tk[0] != '3E' or tk[2] != 'A1' or tk[-1] != '3F':
                    nbad += 1
                    continue
                try:
                    if len(tk) != int(tk[1], 16) + 2:
                        nbad += 1
                        continue
                    n = int(tk[19], 16)
                    if len(tk) - 25 != 10 * n:
                        nbad += 1
                        continue
                except ValueError:
                    nbad += 1
                    continue
                nframe += 1
                pos = 20
                for _ in range(n):
                    # 先按首字节筛，绝大多数 tag 只做 1 次 int()；
                    # 命中目标标签才解析完整块，避免逐块字符串拼装。
                    if int(tk[pos], 16) == want[0] \
                            and int(tk[pos + 1], 16) == want[1] \
                            and int(tk[pos + 2], 16) == want[2] \
                            and int(tk[pos + 3], 16) == want[3]:
                        rows[tag].append((t_use, int(tk[pos + 4], 16), int(tk[pos + 5], 16),
                                          i8(int(tk[pos + 9], 16))))
                    pos += 10
    meta = dict(nline=nline, nframe=nframe, nbad=nbad, tmin=tmin, tmax=tmax)
    return rows, meta


def parse_new_file(path, tag, period=None):
    """新格式轮转日志：返回 (groups, meta)。

    groups = {(station, YYYYMMDD_HH): dict(rows=[(t,seq,kind,rssi)],
                                            tmin, tmax, nframe)}
    只取「原始报文」行；AP设备A1包数据（同帧重复）和推送数据包（转发）
    都不计。station 取帧内 A1 后的 4 字节（如 91-40-12-40 → 91401240）。
    period 非空时只保留该小时/该范围的行。
    """
    want = [int(x, 16) for x in tag.split()]
    start, end = _period_range(period)
    groups = {}
    t = None
    curper = None
    nline = nframe = nbad = 0
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            nline += 1
            if line.startswith(TS2_PREFIX):
                mm = TS2.match(line)
                if not mm:
                    continue
                g = [int(x) for x in mm.groups()]
                t = dt.datetime(g[0], g[1], g[2], g[3], g[4], g[5], g[6] * 1000)
                curper = _new_period(g)
                continue
            if t is None or '原始报文:' not in line:
                continue
            if start and curper < start:
                continue                    # 还没到起始时段，跳过
            if end and curper > end:
                break                       # 轮转日志按时间递增，越过结束时段本文件不再处理
            mx = RX2.search(line)
            if not mx:
                continue
            tk = mx.group(1).replace('-', ' ').split()
            if len(tk) < 25 or tk[0] != '3E' or tk[2] != 'A1' or tk[-1] != '3F':
                nbad += 1
                continue
            try:
                if len(tk) != int(tk[1], 16) + 2:
                    nbad += 1
                    continue
                n = int(tk[19], 16)
                if len(tk) - 25 != 10 * n:
                    nbad += 1
                    continue
            except ValueError:
                nbad += 1
                continue
            nframe += 1
            st = ''.join(tk[3:7])
            key = (st, curper)
            grp = groups.get(key)
            if grp is None:
                grp = dict(rows=[], tmin=t, tmax=t, nframe=0)
                groups[key] = grp
            if t < grp['tmin']:
                grp['tmin'] = t
            if t > grp['tmax']:
                grp['tmax'] = t
            grp['nframe'] += 1
            pos = 20
            for _ in range(n):
                if int(tk[pos], 16) == want[0] \
                        and int(tk[pos + 1], 16) == want[1] \
                        and int(tk[pos + 2], 16) == want[2] \
                        and int(tk[pos + 3], 16) == want[3]:
                    grp['rows'].append((t, int(tk[pos + 4], 16), int(tk[pos + 5], 16),
                                        i8(int(tk[pos + 9], 16))))
                pos += 10
    return groups, dict(nline=nline, nframe=nframe, nbad=nbad)


# 引擎日志（引擎一天数据）标签行：标签蓝牙定位数据-[时间]来自[ip:port]:3E-len-60-...
# 帧体：3E len 60 [本端4B][对端4B] n [n×10B 标签块] [3B 尾]
# 标签块：tag[4] seq[1] kind[1] 保留[4] rssi[1]，字段位置同参考脚本。
# 与主日志的「原始报文: 3E xx A1 ...」不同，单独解析。
ENGINE_LINE = re.compile(
    r'^标签蓝牙定位数据-\[(\d{4})-(\d{2})-(\d{2}) '
    r'(\d{2}):(\d{2}):(\d{2})\.(\d{3})\]来自\[[\d.]+:\d+\]:([0-9A-Fa-f-]+)')


def parse_engine_file(path, tag, period=None):
    """引擎日志标签解析：返回 {(''.join(基站4B), YYYYMMDD_HH): grp}。
    grp 同 parse_new_file：rows=[(t,seq,kind,rssi)] / tmin / tmax / nframe。"""
    want = [int(x, 16) for x in tag.split()]
    start, end = _period_range(period)
    groups = {}
    nline = nframe = nbad = 0
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            nline += 1
            if not line.startswith('标签蓝牙定位数据-'):
                continue
            m = ENGINE_LINE.match(line)
            if not m:
                nbad += 1
                continue
            g = [int(x) for x in m.groups()[:7]]
            per = '%04d%02d%02d_%02d' % (g[0], g[1], g[2], g[3])
            if (start and per < start) or (end and per > end):
                continue
            t = dt.datetime(g[0], g[1], g[2], g[3], g[4], g[5], g[6] * 1000)
            tk = m.group(8).split('-')
            if len(tk) < 15 or tk[0] != '3E' or tk[2] != '60':
                nbad += 1
                continue
            try:
                n = int(tk[11], 16)
                if len(tk) != 15 + 10 * n:
                    nbad += 1
                    continue
            except ValueError:
                nbad += 1
                continue
            nframe += 1
            st = ''.join(tk[3:7])          # 本端 4B，无横杠，与标签帧口径一致
            key = (st, per)
            grp = groups.get(key)
            if grp is None:
                grp = dict(rows=[], tmin=t, tmax=t, nframe=0)
                groups[key] = grp
            if t < grp['tmin']:
                grp['tmin'] = t
            if t > grp['tmax']:
                grp['tmax'] = t
            grp['nframe'] += 1
            pos = 12
            for _ in range(n):
                b = tk[pos:pos + 10]
                if (int(b[0], 16) == want[0] and int(b[1], 16) == want[1]
                        and int(b[2], 16) == want[2] and int(b[3], 16) == want[3]):
                    grp['rows'].append((t, int(b[4], 16), int(b[5], 16),
                                        i8(int(b[9], 16))))
                pos += 10
    return groups, dict(nline=nline, nframe=nframe, nbad=nbad)


def expand(rows):
    """seq 流展开：返回 (positions dict a->(t,seq,kind,rssi), gaps)"""
    rows = sorted(rows, key=lambda x: x[0])
    out, gaps, a, prev, prev_t = {}, [], 0, None, None
    for t, s, k, rssi in rows:
        if prev is None:
            a = 0
        else:
            d = (s - prev) % 256
            if d == 0:
                continue
            if d <= 128:
                a += d
                if d >= 6:
                    gaps.append(dict(t0=prev_t, t1=t, s0=prev, s1=s, miss=d - 1))
            else:
                a += 1
        if a not in out:
            out[a] = (t, s, k, rssi)
        prev, prev_t = s, t
    return out, gaps


def keyed(rows):
    """(圈号, seq) 绝对键 -> kind。照搬参考脚本 keyed()：seq 倒退>128 视为回绕
    圈号+1；重复键保留首次 kind。用于多端按同一空口包并集。"""
    out = {}
    cyc = 0
    prev = None
    for t, s, k, rssi in sorted(rows, key=lambda x: x[0]):
        if prev is not None and (prev - s) > 128:
            cyc += 1
        key = (cyc, s)
        if key not in out:
            out[key] = k
        prev = s
    return out


def complement(per_keys, cfg):
    """多端互补：各端 (圈号,seq) 并集，任一端收到即算收到。
    - 55(split)：并集后按 kind 多数投票定 00/06，对比固定 rate0/rate6。
    - 其它：并集键数对比固定 rate。
    per_keys: [keyed_dict_of_station, ...]（同一时段各端的紧凑键集）"""
    cnt = {}
    for kd in per_keys:
        for key, kk in kd.items():
            cnt.setdefault(key, collections.Counter())[kk] += 1
    if cfg.get('split'):
        maj = [c.most_common(1)[0][0] for c in cnt.values()]
        k0 = sum(1 for k in maj if k == 0)
        k6 = sum(1 for k in maj if k == 6)
        e0, e6 = cfg['rate0'], cfg['rate6']
        return dict(exp0=e0, got0=k0, miss0=e0 - k0,
                    rate0=(e0 - k0) / e0 if e0 else None,
                    exp6=e6, got6=k6, miss6=e6 - k6,
                    rate6=(e6 - k6) / e6 if e6 else None,
                    exp=e0 + e6, got=k0 + k6,
                    miss=(e0 + e6) - (k0 + k6),
                    rate=((e0 + e6) - (k0 + k6)) / (e0 + e6) if (e0 + e6) else None,
                    nkey=len(cnt))
    e = cfg['rate']
    got = len(cnt)
    return dict(exp=e, got=got, miss=e - got, rate=(e - got) / e if e else None,
                nkey=got)


def stat(rows, cfg):
    """按 cfg 的应收速率算应收。仅完整 60 分钟段会进来，应收一律按满 60 分钟计
    （不按日志首尾秒数微调）。55 按 kind0/kind6 两路拆分。"""
    tag = cfg['tag']
    split = cfg.get('split', False)
    pos, gaps = expand(rows)
    m = 60.0   # 完整小时段固定按 60 分钟；不满 1 小时的段在 analyze 已剔除
    kinds = collections.Counter(v[2] for v in pos.values())
    # 只保留 RSSI 求和与计数，供上层汇总用；不再把逐包明细常驻内存
    sigsum = nsig = sigsum0 = nsig0 = sigsum6 = nsig6 = 0
    # 按分钟聚合 RSSI：minute -> [sum, count]，供信号强度折线图用。
    # 只留 60 个桶/小时/站，内存可忽略；保存 sum+count 便于跨基站加权合并。
    sigmin = {}
    for v in pos.values():
        r = v[3]
        sigsum += r
        nsig += 1
        try:
            mi = v[0].minute
            b = sigmin.get(mi)
            if b is None:
                sigmin[mi] = [r, 1]
            else:
                b[0] += r
                b[1] += 1
        except Exception:
            pass
        if split and v[2] == 0:
            sigsum0 += r
            nsig0 += 1
        elif split and v[2] == 6:
            sigsum6 += r
            nsig6 += 1
    sig = round(sigsum / nsig, 1) if nsig else None
    if split:
        exp0 = int(round(cfg['rate0'] * m / 60.0))
        exp6 = int(round(cfg['rate6'] * m / 60.0))
        k0, k6 = kinds.get(0, 0), kinds.get(6, 0)
        exp = exp0 + exp6
        got = k0 + k6
        return dict(exp=exp, got=got, miss=exp - got,
                    rate=(exp - got) / exp if exp else None, sig=sig,
                    kinds=dict(sorted(kinds.items())), gaps=gaps,
                    sigsum=sigsum, nsig=nsig, sigmin=sigmin,
                    sigsum0=sigsum0, nsig0=nsig0,
                    sigsum6=sigsum6, nsig6=nsig6,
                    exp0=exp0, got0=k0, miss0=exp0 - k0,
                    rate0=(exp0 - k0) / exp0 if exp0 else None,
                    sig0=round(sigsum0 / nsig0, 1) if nsig0 else None,
                    exp6=exp6, got6=k6, miss6=exp6 - k6,
                    rate6=(exp6 - k6) / exp6 if exp6 else None,
                    sig6=round(sigsum6 / nsig6, 1) if nsig6 else None)
    else:
        exp = int(round(cfg['rate'] * m / 60.0))
        got = len(pos)
        return dict(exp=exp, got=got, miss=exp - got,
                    rate=(exp - got) / exp if exp else None, sig=sig,
                    kinds=dict(sorted(kinds.items())), gaps=gaps,
                    sigsum=sigsum, nsig=nsig, sigmin=sigmin)


def pct(v):
    return '-' if v is None else '%.2f%%' % (v * 100)


def fmt_period(per):
    """'20261207_14' -> '12-07 14:00~15:00'（跨小时 23->00 自动进位）"""
    try:
        d, h = per.split('_')
        mm, dd = d[4:6], d[6:8]
        hh = int(h)
        return '%s-%s %02d:00~%02d:00' % (mm, dd, hh, (hh + 1) % 24)
    except Exception:
        return per


def _fmt_hour(p):
    """'20261208_20' -> '12-08 20:00'。"""
    try:
        d, h = p.split('_')
        return '%s-%s %s:00' % (d[4:6], d[6:8], h)
    except Exception:
        return p


def _range_text(res):
    """用户选的起止时段的可读文本；未选时用实际纳入的时段。"""
    start, end = _period_range(res.get('selected'))
    pers = sorted(res.get('periods') or [])
    if start or end:
        return '%s ~ %s' % (_fmt_hour(start) if start else '最早',
                            _fmt_hour(end) if end else '最新')
    if not pers:
        return '全部时段'
    if len(pers) == 1:
        return _fmt_hour(pers[0])
    return '%s ~ %s' % (_fmt_hour(pers[0]), _fmt_hour(pers[-1]))


def export_name(res, suffix):
    """导出默认名：月_日_时to月_日_时 + 标签号 + 后缀，起止以用户选择为准。"""
    tag = re.sub(r'[^0-9A-Za-z]+', '', res['cfg']['label']) or res['cfg']['label']
    def short(p):
        try:
            d, h = p.split('_')
            return '%s_%s_%s' % (d[4:6], d[6:8], h)
        except Exception:
            return p
    start, end = _period_range(res.get('selected'))
    pers = sorted(res['periods'])
    if start or end:
        span = ('%sto%s' % (short(start), short(end))
                if start and end and start != end else short(start or end))
    elif not pers:
        span = 'all'
    elif len(pers) == 1:
        span = short(pers[0])
    else:
        span = '%sto%s' % (short(pers[0]), short(pers[-1]))
    return '%s_%s%s' % (span, tag, suffix)


def analyze(root, cfg, period=None, progress=None, engine=False, online=None):
    """单标签分析：cfg 由 make_cfg() 生成。period 为单小时字符串或 (起, 止) 范围。
    progress(done, total) 可选：每解析完一个文件回调一次（供 GUI 进度条用）。
    engine=True 时解析引擎日志的「标签蓝牙定位数据」帧；
    online 为 {(基站,时段):bool}，False 的段整段剔除（离线不看标签丢包）。"""
    tag = cfg['tag']
    split = cfg.get('split', False)
    start, end = _period_range(period)
    files = find_logs(root)
    if start or end:
        # 新格式文件名不含小时，必须读文件内容才能判断，先全部保留
        files = [f for f in files if f[1] is None or _in_period(f[1], start, end)]
        if not files:
            raise ValueError('目录下没有该时段范围的日志。')
    if not files:
        raise ValueError('目录下未找到可识别的 .log 日志：\n%s' % root)
    # 统一按 (基站, 小时) 合并：老格式一文件一段；新格式一个文件跨多小时、
    # 同一小时又跨多个轮转文件，必须拼起来再展开 seq。
    # 文件解析并行：各文件无共享状态，线程池解析后按 idx 顺序在主线程合并。
    total = len(files)

    def _parse_one(idx, st, per, path):
        """在 worker 线程里解析单个文件，返回 (idx, st, per, result)。"""
        if st is None:
            # 新格式文件级快速跳过：只读首尾 64KB 拿时间戳，
            # 首行晚于结束 / 末行早于起始 → 整篇不在范围内，不逐行读。
            if start or end:
                p_first = _edge_period(path, tail=False)
                p_last = _edge_period(path, tail=True)
                if p_first and p_last and (
                        (end and p_first > end) or (start and p_last < start)):
                    return (idx, st, per, None)   # None=跳过
            if engine:
                parts, mt = parse_engine_file(path, tag, period)
            else:
                parts, mt = parse_new_file(path, tag, period)
            return (idx, st, per, ('new', parts, mt))
        # 文件名前缀是 COM 的走串口 hex 日志，数字前缀走 A1 帧日志
        if st.upper().startswith('COM'):
            rows, mt = parse_com_file(path, tag)
        else:
            rows, mt = parse_file(path, tag)
        return (idx, st, per, ('file', rows[tag], mt))

    groups = {}
    nworkers = max(1, min(8, (os.cpu_count() or 2), total))
    p_lock = threading.Lock()
    done = [0]

    def _emit_progress():
        if not progress:
            return
        with p_lock:
            done[0] += 1
            cur = done[0]
        progress(cur, total)   # queue.put 线程安全；跳过也推进度避免卡条

    if nworkers == 1:
        results = [_parse_one(i, st, per, path)
                   for i, (st, per, path) in enumerate(files, 1)]
        for r in results:
            _emit_progress()
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=nworkers) as ex:
            futs = [ex.submit(_parse_one, i, st, per, path)
                    for i, (st, per, path) in enumerate(files, 1)]
            results = []
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())
                _emit_progress()   # 每完成一个推进度（完成顺序即进度）
        results.sort(key=lambda x: x[0])   # 按原顺序合并，保证结果确定

    for idx, st, per, result in results:
        if result is None:
            continue
        kind, payload, mt = result
        if kind == 'new':
            for key, g in payload.items():
                cur = groups.get(key)
                if cur is None:
                    groups[key] = g
                else:
                    cur['rows'].extend(g['rows'])
                    cur['tmin'] = min(cur['tmin'], g['tmin'])
                    cur['tmax'] = max(cur['tmax'], g['tmax'])
                    cur['nframe'] += g['nframe']
        else:
            groups[(st, per)] = dict(rows=payload, tmin=mt['tmin'],
                                     tmax=mt['tmax'], nframe=mt['nframe'])
    meta, S, AGG = {}, {}, {}
    KEYS = {}       # (st, per) -> 紧凑 (圈号,seq)->kind 键集，供互补用
    stations, periods = set(), set()
    excluded = []   # 覆盖不足 1 小时 / 基站离线的段（整段剔除）
    for (st, per), g in groups.items():
        # 在线过滤：心跳完整度不足（离线）的基站时段整段剔除，不算标签丢包
        if online and online.get((st, per), True) is False:
            excluded.append((st, per, -1.0))
            continue
        rows_tag = g['rows']
        cov = ((g['tmax'] - g['tmin']).total_seconds() / 60.0
               if g['tmin'] and g['tmax'] else 0)
        mt = dict(nframe=g['nframe'], cov=cov)
        if cov < 59.0:      # 不满 1 小时（留 1 分钟边界余量）整段剔除
            excluded.append((st, per, round(cov, 1)))
            continue
        meta[(st, per)] = mt
        stations.add(st)
        periods.add(per)
        S[(st, per, tag)] = stat(rows_tag, cfg)
        # 互补只需 (圈号,seq)->kind 紧凑键集；逐包明细用完即弃，内存与日志总量无关
        KEYS[(st, per)] = keyed(rows_tag)
        del rows_tag
    del groups
    stations, periods = sorted(stations), sorted(periods)
    # 多端互补：每个完整小时，把该时段所有端的键集并起来算一次
    COMP = {}
    for per in periods:
        per_keys = [KEYS[(st, per)] for st in stations if (st, per) in KEYS]
        COMP[per] = complement(per_keys, cfg)
    if not stations:
        raise ValueError('没有覆盖满 1 小时的日志段，无法分析。\n'
                         + '\n'.join('%s %s 仅 %.1f 分钟' % x for x in excluded[:10]))
    for st in stations:
        e = g = 0
        kinds = collections.Counter()
        sigsum = nsig = 0
        e0 = g0 = e6 = g6 = 0
        for per in periods:
            s = S.get((st, per, tag))
            if not s or not s['exp']:
                continue
            e += s['exp']
            g += s['got']
            kinds.update(s['kinds'])
            sigsum += s['sigsum']
            nsig += s['nsig']
            if split:
                e0 += s['exp0']; g0 += s['got0']
                e6 += s['exp6']; g6 += s['got6']
        agg = dict(exp=e, got=g, miss=e - g,
                   rate=(e - g) / e if e else None,
                   kinds=dict(sorted(kinds.items())),
                   sig=round(sigsum / nsig, 1) if nsig else None)
        if split:
            agg.update(exp0=e0, got0=g0, miss0=e0 - g0,
                       rate0=(e0 - g0) / e0 if e0 else None,
                       exp6=e6, got6=g6, miss6=e6 - g6,
                       rate6=(e6 - g6) / e6 if e6 else None)
        AGG[(st, tag)] = agg
    per_rate = {}
    for per in periods:
        e = g = 0
        for st in stations:
            s = S.get((st, per, tag))
            if s:
                e += s['exp']
                g += s['got']
        per_rate[per] = (e - g) / e if e else None
    return dict(root=root, files=files, stations=stations, periods=periods,
                cfg=cfg, meta=meta, S=S, AGG=AGG, per_rate=per_rate,
                COMP=COMP, KEYS=KEYS, excluded=excluded, selected=period)


# ==== 基站心跳完整度模式（自动识别，与单标签丢包模式并存）====
# 判定口径：应收 = 实际覆盖秒数 / 该基站心跳周期 + 1（N 个点跨 N-1 个间隔）；
# 完整度 = 实收 / 应收；实收 >= 应收一半（50%）即视为该时段在线/完整。
# 不满 1 小时按真实覆盖时长算应收，不剔除。周期按各基站心跳间隔众数自动推断。
HB_KEYWORD = '基站&星链设备心跳指令'
MODE_HB = '__HB__'
HB_LINE = re.compile(
    r'^' + HB_KEYWORD + r'-\[(\d{4})-(\d{2})-(\d{2}) '
    r'(\d{2}):(\d{2}):(\d{2})\.(\d{3})\]来自\[[\d.]+:\d+\]:([0-9A-F-]+)')


def detect_mode(root):
    """读日志文件开头识别模式：含「基站&星链设备心跳指令」返回 'hb'，否则 'tag'。"""
    try:
        files = find_logs(root)
    except Exception:
        return 'tag'
    for _st, _per, path in files[:30]:
        try:
            with open(path, 'rb') as fh:
                head = fh.read(16384).decode('utf-8', 'replace')
        except OSError:
            continue
        if HB_KEYWORD in head:
            return 'hb'
    return 'tag'


def parse_hb_file(path, period=None):
    """解析单个日志里的基站心跳指令行。
    返回 {(dev, YYYYMMDD_HH): dict(n, tmin, tmax, gaps)}；gaps=整数秒间隔计数。"""
    start, end = _period_range(period)
    groups = {}
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            m = HB_LINE.match(line)
            if not m:
                continue
            g = [int(x) for x in m.groups()[:7]]
            per = '%04d%02d%02d_%02d' % (g[0], g[1], g[2], g[3])
            if (start and per < start) or (end and per > end):
                continue
            parts = m.group(8).split('-')
            if len(parts) < 7:
                continue
            dev = '-'.join(parts[3:7])   # A1 后 4 字节 = 基站设备号
            cur = dt.datetime(g[0], g[1], g[2], g[3], g[4], g[5], g[6] * 1000)
            key = (dev, per)
            grp = groups.get(key)
            if grp is None:
                grp = dict(n=0, tmin=cur, tmax=cur, gaps=collections.Counter(), prev=None)
                groups[key] = grp
            grp['n'] += 1
            if cur < grp['tmin']:
                grp['tmin'] = cur
            if cur > grp['tmax']:
                grp['tmax'] = cur
            prev = grp['prev']
            if prev is not None:
                d = (cur - prev).total_seconds()
                if 1 <= d <= 60:
                    grp['gaps'][int(round(d))] += 1
            grp['prev'] = cur
    for grp in groups.values():
        grp.pop('prev', None)   # gap 只在单文件内累计，不跨文件
    return groups


def analyze_hb(root, period=None, progress=None):
    """基站心跳完整度：应收=覆盖秒数/周期+1，实收=心跳条数，完整度=实收/应收。
    实收过半（>=50%）算在线；不满 1 小时按实际覆盖，不剔除。返回结构与 analyze 对齐。"""
    files = find_logs(root)
    if not files:
        raise ValueError('目录下未找到可识别的 .log 日志：\n%s' % root)
    total = len(files)
    nworkers = max(1, min(8, (os.cpu_count() or 2), total))
    done = [0]
    lock = threading.Lock()

    def _one(idx, path):
        return idx, parse_hb_file(path, period)

    def _emit():
        if not progress:
            return
        with lock:
            done[0] += 1
            cur = done[0]
        progress(cur, total)

    results = []
    if nworkers == 1:
        for i, (_st, _per, path) in enumerate(files, 1):
            results.append(_one(i, path))
            _emit()
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=nworkers) as ex:
            futs = [ex.submit(_one, i, path)
                    for i, (_st, _per, path) in enumerate(files, 1)]
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())
                _emit()
        results.sort(key=lambda x: x[0])

    groups = {}
    for _idx, payload in results:
        for key, gp in payload.items():
            cur = groups.get(key)
            if cur is None:
                groups[key] = dict(gp)
            else:
                cur['n'] += gp['n']
                cur['tmin'] = min(cur['tmin'], gp['tmin'])
                cur['tmax'] = max(cur['tmax'], gp['tmax'])
                cur['gaps'].update(gp['gaps'])
    if not groups:
        raise ValueError('日志里没找到「%s」数据。' % HB_KEYWORD)

    # 按基站推断心跳周期（间隔众数）
    dev_gaps = collections.defaultdict(collections.Counter)
    for (dev, per), gp in groups.items():
        dev_gaps[dev].update(gp['gaps'])
    all_gaps = collections.Counter()
    for c in dev_gaps.values():
        all_gaps.update(c)
    global_p = all_gaps.most_common(1)[0][0] if all_gaps else 15
    period_s = {dev: (c.most_common(1)[0][0] if c else global_p)
                for dev, c in dev_gaps.items()}

    # 应收基准 = 该时段日志的整体覆盖（取该时段所有基站里最长的跨度），
    # 不能用单个基站自己的跨度——否则基站离线时跨度跟着缩短，缺口被掩盖成 100%。
    period_cov = {}
    for (dev, per), gp in groups.items():
        c = (gp['tmax'] - gp['tmin']).total_seconds()
        if c > period_cov.get(per, 0):
            period_cov[per] = c

    meta, S, AGG = {}, {}, {}
    stations = sorted({dev for dev, per in groups})
    periods = sorted(period_cov)
    for dev in stations:
        p = period_s[dev]
        for per in periods:
            cov = period_cov[per]
            gp = groups.get((dev, per))
            got = gp['n'] if gp else 0
            exp = int(round(cov / float(p))) + 1 if cov > 0 else got
            miss = max(0, exp - got)
            rate = min(1.0, got / float(exp)) if exp else None
            online = bool(rate is not None and rate >= 0.5)
            meta[(dev, per)] = dict(cov=cov / 60.0, period_s=p, nframe=got)
            S[(dev, per, MODE_HB)] = dict(exp=exp, got=got, miss=miss, rate=rate,
                                           online=online, period_s=p,
                                           cov=cov, present=bool(gp))
    for dev in stations:
        keys = [(dev, per, MODE_HB) for per in periods if (dev, per, MODE_HB) in S]
        e = sum(S[k]['exp'] for k in keys)
        gt = sum(S[k]['got'] for k in keys)
        AGG[(dev, MODE_HB)] = dict(
            exp=e, got=gt, miss=max(0, e - gt),
            rate=min(1.0, gt / float(e)) if e else None,
            online=sum(1 for k in keys if S[k]['online']), total=len(keys),
            period_s=period_s.get(dev))
    cfg = dict(label='心跳完整度', tag=MODE_HB, rate=None, filetag='HB心跳完整度')
    return dict(root=root, files=files, stations=stations, periods=periods,
                cfg=cfg, meta=meta, S=S, AGG=AGG, COMP={}, KEYS={},
                excluded=[], selected=period, mode='hb')


def hb_online_map(hb_res):
    """完整度结果 → {(无横杠基站, 时段): 在线bool}。
    心跳帧基站名带横杠(71-10-01-62)，标签帧无横杠(71100162)，此处统一去掉横杠，
    供标签分析按「基站×小时」过滤离线段。"""
    out = {}
    for (dev, per, _), v in hb_res['S'].items():
        out[(dev.replace('-', ''), per)] = bool(v.get('online'))
    return out


def subset_hb(res, stations):
    """按勾选基站生成完整度结果副本。"""
    keep = set(stations)
    if not keep:
        raise ValueError('请至少勾选一个基站。')
    out = dict(res)
    out['stations'] = [st for st in res['stations'] if st in keep]
    out['S'] = {k: v for k, v in res['S'].items() if k[0] in keep}
    out['AGG'] = {k: v for k, v in res['AGG'].items() if k[0] in keep}
    out['meta'] = {k: v for k, v in res['meta'].items() if k[0] in keep}
    return out


def subset_res(res, stations):
    """按勾选基站生成导出用结果副本；互补与逐小时合计按勾选端重算。"""
    keep = set(stations)
    if not keep:
        raise ValueError('请至少勾选一个基站。')
    out = dict(res)
    out['stations'] = [s for s in res['stations'] if s in keep]
    out['S'] = {k: v for k, v in res['S'].items() if k[0] in keep}
    out['AGG'] = {k: v for k, v in res['AGG'].items() if k[0] in keep}
    out['meta'] = {k: v for k, v in res['meta'].items() if k[0] in keep}
    out['excluded'] = [x for x in res['excluded'] if x[0] in keep]
    cfg, tag = res['cfg'], res['cfg']['tag']
    COMP, per_rate = {}, {}
    for per in res['periods']:
        keys = [res['KEYS'][(st, per)] for st in out['stations']
                if (st, per) in res['KEYS']]
        COMP[per] = complement(keys, cfg) if keys else None
        e = g = 0
        for st in out['stations']:
            s = out['S'].get((st, per, tag))
            if s:
                e += s['exp']
                g += s['got']
        per_rate[per] = (e - g) / e if e else None
    out['COMP'] = COMP
    out['per_rate'] = per_rate
    return out


def diagnose(res):
    """返回诊断文本（动态）"""
    cfg = res['cfg']
    tag = cfg['tag']
    label = cfg['label']
    lines = []
    if res.get('excluded'):
        lines.append('【剔除段】以下日志段整段不参与分析（覆盖不足 1 小时 / 基站心跳离线）：')
        for st, per, cov in res['excluded'][:10]:
            lines.append('  %s %s : %s' % (st, per, '%s' % ('基站离线' if cov < 0 else '%.1f 分钟' % cov)))
        lines.append('')
    abn = [(p, r) for p, r in sorted(res['per_rate'].items()) if (r or 0) > 0.30]
    if abn:
        lines.append('【异常时段】以下完整小时丢包率 >30%，需排查：')
        for p, r in abn:
            lines.append('  %s : %s' % (p, pct(r)))
        lines.append('')
    # RSSI 最低的两个站（当前标签）
    ranked = sorted(((st, res['AGG'][(st, tag)]['sig']) for st in res['stations']
                     if res['AGG'][(st, tag)]['sig'] is not None), key=lambda x: x[1])
    if ranked:
        lines.append('【弱信号站】%s 标签平均 RSSI 最低的站：' % label)
        for st, sig in ranked[:2]:
            r = res['AGG'][(st, tag)]['rate']
            lines.append('  %s : %s dBm，丢包率 %s' % (st, sig, pct(r)))
        lines.append('  信号裕量不足会导致空口漏包，建议调整天线位置/增益，目标 RSSI ≥ -60 dBm。')
        lines.append('')
    # 多端互补结论：互补丢包率 vs 各单端，判断标签是否真丢
    if res.get('COMP'):
        lines.append('【多端互补】各端按 (圈号,seq) 并集，同一空口包任一端收到即算收到：')
        for per in sorted(res['COMP']):
            c = res['COMP'][per]
            worst = max((res['S'][(st, per, tag)]['rate'] or 0) for st in res['stations']
                        if (st, per, tag) in res['S'])
            gain = (worst - (c['rate'] or 0)) * 100
            lines.append('  %s : 互补丢包 %s（实收 %d/%d），最差单端 %s，互补挽回 %.1f 个百分点'
                         % (per, pct(c['rate']), c['got'], c['exp'], pct(worst), gain))
        lines.append('  互补丢包率远低于单端 → 单端缺口主要是分集接收差异，非标签真丢；')
        lines.append('  以互补列判断标签是否真丢。若互补仍高，才需排查空口/标签。')
        lines.append('')
    if cfg.get('split'):
        lines.append('【口径】应收按固定速率 × 60 分钟：%s = %d/小时（kind0 %d + kind6 %d）；' % (
            tag, cfg['rate'], cfg['rate0'], cfg['rate6']))
    else:
        lines.append('【口径】应收按固定速率 × 60 分钟：%s = %d/小时；' % (tag, cfg['rate']))
    lines.append('不满 1 小时的段整段剔除。实收为 seq 展开去重后的包数。互补按 (圈号,seq) 并集。')
    lines.append('修复建议：弱信号站调天线、排查空口干扰，修复后重跑复测。')
    return '\n'.join(lines)


def build_html(res):
    """导出：表一版式——时段行 × 每端 00/06 两列 + 深色互补末列。
    只输出这一张表，其余章节不导出。端数 = 实际识别到的基站数（动态）。"""
    cfg = res['cfg']
    tag = cfg['tag']
    label = cfg['label']
    split = bool(cfg.get('split'))
    stations = res['stations']
    periods = res['periods']
    n = len(stations)
    # 每端配色：首端橙，其余循环区分；互补列深色
    COLORS = [('#FFF7ED', '#EA580C'), ('#FAF5FF', '#9333EA'),
              ('#EFF6FF', '#2563EB'), ('#F0FDF4', '#16A34A'),
              ('#ECFEFF', '#0891B2'), ('#FDF2F8', '#DB2777'),
              ('#FFFBEB', '#B45309'), ('#F5F3FF', '#6D28D9')]
    L = []
    A = L.append
    A('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">')
    A('<title>%s · %s 标签 00/06 空口序号缺口</title>' % (
        html.escape(os.path.basename(res['root'])), html.escape(label)))
    A('<style>')
    A('body{font-family:"Microsoft YaHei",Arial,sans-serif;font-size:13px;color:#2c3e50;margin:20px;background:#f4f6f9}')
    A('.wrap{max-width:1500px;margin:0 auto;background:#fff;border-radius:8px;padding:20px 26px}')
    A('h1{font-size:19px;margin:0 0 6px;color:#22303f}')
    A('h2.tb{font-size:15px;margin:22px 0 8px;color:#22303f;border-left:4px solid #455a64;padding-left:9px}')
    A('.sub{font-size:12px;color:#5a6b7b;line-height:1.9;margin-bottom:14px}')
    A('table{border-collapse:collapse;font-size:12px;background:#fff;width:100%}')
    A('th,td{border:1px solid #d8e0e8;padding:6px 8px;text-align:center;white-space:nowrap}')
    A('th.hdr{background:#eef3f8;font-weight:600;color:#34495e}')
    A('.hour{font-weight:600;background:#fafcfd;color:#22303f}')
    A('.num{font-variant-numeric:tabular-nums}')
    A('.hot{color:#c00;font-weight:700;font-variant-numeric:tabular-nums}')
    A('.legend{color:#c00;font-weight:700}')
    A('.lc{display:inline-block;line-height:1.5;font-size:11px}')
    A('.lc span{display:block}.lc .p{color:#34495e;font-variant-numeric:tabular-nums;font-weight:600}')
    A('.lc .p.hot{color:#c00;font-weight:700}.lc .s{color:#5a6b7b;font-size:10px}.lc b{font-variant-numeric:tabular-nums}')
    A('.note{font-size:12px;color:#5a6b7b;line-height:1.9;background:#f7fafc;border:1px solid #dde6ef;padding:10px 14px;border-radius:5px;margin-top:16px}')
    A('.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px;vertical-align:middle}')
    A('th .cat{display:block;font-weight:400;font-size:10px;opacity:.9;margin-top:2px}')
    A('.sep{border-left:2px solid #cbd5e0!important}')
    A('.comp{background:#263238!important;color:#fff!important}.comp-hd{background:#37474f!important;color:#fff!important}')
    A('.comp .p{color:#fff!important}.comp .s{color:#cfd8dc!important}')
    A('</style></head><body><div class="wrap">')
    A('<h1>%s · %s 标签丢包分析</h1>' % (
        html.escape(os.path.basename(res['root'])), html.escape(label)))
    if split:
        head = '一、%s 标签分 00/06 空口序号缺口（%d 端 + 互补）' % (label, n)
    else:
        head = '一、%s 标签空口序号缺口（%d 端 + 互补）' % (label, n)
    nexcl = len(res['excluded'])
    noff = sum(1 for x in res['excluded'] if x[2] < 0)
    gate = ''
    if noff:
        gate = '；其中基站离线剔除 %d 段（心跳完整度不足50%%）' % noff
    A('<div class="sub">分析范围 <b>%s</b>｜快照 <b>%s</b>｜数据源 <b>%s</b>'
      '（%d 个日志，纳入 %d 端，剔除 %d 段%s）。'
      '标签 %s = <b>%s</b>。应收 <b>%s/h</b>。<b class="legend">&gt;5%%</b> 标红。</div>' % (
          html.escape(_range_text(res)),
          dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
          html.escape(res['root']), len(res['files']), n, nexcl, gate,
          html.escape(label), tag,
          ('%d（kind0 %d + kind6 %d）' % (cfg['rate'], cfg['rate0'], cfg['rate6'])
           if split else str(cfg['rate']))))
    A('<h2 class="tb">%s</h2>' % head)
    span = 2 if split else 1
    A('<table><thead><tr><th class="hdr" rowspan="2">时段</th>')
    for i, st in enumerate(stations):
        bg, fg = COLORS[i % len(COLORS)]
        sep = '' if i == 0 else ' sep'
        A('<th colspan="%d" class="%s" style="background:%s;color:%s"><span class="dot" style="background:%s"></span>%s</th>' % (
            span, sep, bg, fg, fg, html.escape(st)))
    A('<th colspan="%d" class="comp-hd sep">%d 端互补</th></tr><tr>' % (span, n))
    for i, st in enumerate(stations):
        bg, fg = COLORS[i % len(COLORS)]
        sep = '' if i == 0 else ' sep'
        v = ('00类 丢包%%<span class="cat">应收 %d</span>' % cfg['rate0']) if split else (
            '丢包%%<span class="cat">应收 %d</span>' % cfg['rate'])
        A('<th class="%s" style="background:%s;color:%s;font-weight:500">%s</th>' % (sep, bg, fg, v))
        if split:
            A('<th class="%s" style="background:%s;color:%s;font-weight:500">06类 丢包%%<span class="cat">应收 %d</span></th>' % (
                sep, bg, fg, cfg['rate6']))
    if split:
        A('<th class="comp-hd" style="font-weight:500">00类</th><th class="comp-hd" style="font-weight:500">06类</th>')
    else:
        A('<th class="comp-hd" style="font-weight:500">丢包%</th>')
    A('</tr></thead><tbody>')

    def cell(rate, miss, bg, fg, sep, comp=False):
        hot = (rate or 0) > 0.05
        if comp:
            cls = 'num comp%s' % sep
            pc = 'p hot' if hot else 'p'
        else:
            cls = 'num%s' % sep
            pc = 'p hot' if hot else 'p'
        return ('<td class="%s" style="background:%s;color:%s"><span class="lc">'
                '<span class="%s">%s</span><span class="s">少收 <b>%d</b></span></span></td>' % (
                    cls, bg, fg, pc, pct(rate), miss))

    for per in periods:
        mt = res['meta'].get((stations[0], per))
        cov = mt.get('cov', 60) if mt else 60
        A('<tr><td class="hour">%s（覆盖%d分）</td>' % (fmt_period(per), int(round(cov))))
        for i, st in enumerate(stations):
            bg, fg = COLORS[i % len(COLORS)]
            sep = '' if i == 0 else ' sep'
            s = res['S'].get((st, per, tag))
            if not s or not s['exp']:
                A('<td class="na%s">-</td>' % sep)
                if split:
                    A('<td class="na">-</td>')
                continue
            if split:
                A(cell(s['rate0'], s['miss0'], bg, fg, sep))
                A(cell(s['rate6'], s['miss6'], bg, fg, ''))
            else:
                A(cell(s['rate'], s['miss'], bg, fg, sep))
        c = res['COMP'].get(per)
        if c is None:
            A('<td colspan="%d" class="na comp sep">-</td>' % span)
        elif split:
            A(cell(c['rate0'], c['miss0'], '#263238', '#fff', ' sep', True))
            A(cell(c['rate6'], c['miss6'], '#263238', '#fff', ' sep', True))
        else:
            A(cell(c['rate'], c['miss'], '#263238', '#fff', ' sep', True))
        A('</tr>')
    A('</tbody></table>')
    if split:
        A('<div class="note">· 空口序号缺口：%s 的 00/06 共享序号流，理论应收 %d/%d 包/小时；'
          '少收 = 应收 − 实收，此缺口为<b>标签→基站段</b>，<b>不是网络传输丢包</b>。<br>'
          '· <b>%d 端互补</b>（深色末列）：目录内 %d 个网络基站按 (圈号,序号) 并集，'
          '同一空口包任一端收到即算收到；00/06 按 kind 多数投票归类。<br>'
          '· 单端缺口含分集接收差异，<b>以互补列判断标签是否真丢</b>。'
          '不满 1 小时的段整段剔除。</div>' % (
              label, cfg['rate0'], cfg['rate6'], n, n))
    else:
        A('<div class="note">· 空口序号缺口：应收 %d 包/小时；少收 = 应收 − 实收，'
          '此缺口为<b>标签→基站段</b>，<b>不是网络传输丢包</b>。<br>'
          '· <b>%d 端互补</b>（深色末列）：目录内 %d 个网络基站按 (圈号,序号) 并集，'
          '同一空口包任一端收到即算收到。<br>'
          '· 单端缺口含分集接收差异，<b>以互补列判断标签是否真丢</b>。'
          '不满 1 小时的段整段剔除。</div>' % (cfg['rate'], n, n))
    A('</div></body></html>')
    return '\n'.join(L)



def build_html_hb(res):
    """基站心跳完整度报表：时段行 × 基站列，每格显示完整度% + 少收条数。
    完整度 >= 50% 视为在线（正常色），< 50% 离线标红。"""
    stations = res['stations']
    periods = res['periods']
    n = len(stations)
    COLORS = [('#F0FDF4', '#16A34A'), ('#EFF6FF', '#2563EB'),
              ('#FAF5FF', '#9333EA'), ('#ECFEFF', '#0891B2'),
              ('#FFF7ED', '#EA580C'), ('#FDF2F8', '#DB2777'),
              ('#FFFBEB', '#B45309'), ('#F5F3FF', '#6D28D9')]
    L = []
    A = L.append
    A('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">')
    A('<title>%s · 基站心跳完整度</title>' % html.escape(os.path.basename(res['root'])))
    A('<style>')
    A('body{font-family:"Microsoft YaHei",Arial,sans-serif;font-size:13px;color:#2c3e50;margin:20px;background:#f4f6f9}')
    A('.wrap{max-width:1400px;margin:0 auto;background:#fff;border-radius:8px;padding:20px 26px}')
    A('h1{font-size:19px;margin:0 0 6px;color:#22303f}')
    A('h2.tb{font-size:15px;margin:22px 0 8px;color:#22303f;border-left:4px solid #455a64;padding-left:9px}')
    A('.sub{font-size:12px;color:#5a6b7b;line-height:1.9;margin-bottom:14px}')
    A('table{border-collapse:collapse;font-size:12px;background:#fff;width:100%}')
    A('th,td{border:1px solid #d8e0e8;padding:6px 8px;text-align:center;white-space:nowrap}')
    A('th.hdr{background:#eef3f8;font-weight:600;color:#34495e}')
    A('.hour{font-weight:600;background:#fafcfd;color:#22303f}')
    A('.num{font-variant-numeric:tabular-nums}')
    A('.lc{display:inline-block;line-height:1.5;font-size:11px}')
    A('.lc span{display:block}.lc .p{font-variant-numeric:tabular-nums;font-weight:600}')
    A('.lc .s{color:#5a6b7b;font-size:10px}.lc b{font-variant-numeric:tabular-nums}')
    A('.hot{color:#c00;font-weight:700}')
    A('.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px;vertical-align:middle}')
    A('.sep{border-left:2px solid #cbd5e0!important}')
    A('.tot{background:#263238!important;color:#fff!important;font-weight:600}')
    A('.note{font-size:12px;color:#5a6b7b;line-height:1.9;background:#f7fafc;border:1px solid #dde6ef;padding:10px 14px;border-radius:5px;margin-top:16px}')
    A('</style></head><body><div class="wrap">')
    A('<h1>%s · 基站心跳完整度</h1>' % html.escape(os.path.basename(res['root'])))
    A('<div class="sub">分析范围 <b>%s</b>｜快照 <b>%s</b>｜数据源 <b>%s</b>'
      '（%d 个日志，%d 基站 × %d 小时）。'
      '应收 = 时段覆盖秒数 ÷ 心跳周期 + 1；完整度 = 实收 ÷ 应收；'
      '<b>实收过半（≥50%%）即算在线</b>，不足半标红。不满 1 小时按真实覆盖算，不剔除。</div>' % (
          html.escape(_range_text(res)),
          dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
          html.escape(res['root']), len(res['files']), n, len(periods)))
    A('<h2 class="tb">一、基站心跳完整度（%d 基站，逐小时）</h2>' % n)
    A('<table><thead><tr><th class="hdr" rowspan="2">时段</th>')
    for i, st in enumerate(stations):
        bg, fg = COLORS[i % len(COLORS)]
        sep = '' if i == 0 else ' sep'
        p = res['AGG'][(st, MODE_HB)]['period_s']
        A('<th colspan="1" class="%s" style="background:%s;color:%s"><span class="dot" style="background:%s"></span>%s<span style="display:block;font-weight:400;font-size:10px">周期 %ds</span></th>' % (
            sep, bg, fg, fg, html.escape(st), p))
    A('<th class="hdr sep">全网合计</th></tr><tr>')
    for i, st in enumerate(stations):
        bg, fg = COLORS[i % len(COLORS)]
        sep = '' if i == 0 else ' sep'
        A('<th class="%s" style="background:%s;color:%s;font-weight:500">完整度%%<span style="display:block;font-weight:400;font-size:10px">实收/应收</span></th>' % (
            sep, bg, fg))
    A('<th class="hdr sep">完整度%</th></tr></thead><tbody>')

    def hb_cell(s, bg, fg, sep):
        if not s:
            return '<td class="na%s">-</td>' % sep
        hot = not s['online']
        pc = 'p hot' if hot else 'p'
        return ('<td class="num%s" style="background:%s;color:%s"><span class="lc">'
                '<span class="%s">%s</span>'
                '<span class="s">收 <b>%d</b>/%d　少 <b>%d</b></span></span></td>' % (
                    sep, bg, fg, pc, pct(s['rate']), s['got'], s['exp'], s['miss']))

    for per in periods:
        cov = period_cov = None
        mt = res['meta'].get((stations[0], per)) if stations else None
        cov = mt.get('cov', 60) if mt else 60
        A('<tr><td class="hour">%s（覆盖%d分）</td>' % (fmt_period(per), int(round(cov))))
        te = tg = 0
        for i, st in enumerate(stations):
            bg, fg = COLORS[i % len(COLORS)]
            sep = '' if i == 0 else ' sep'
            s = res['S'].get((st, per, MODE_HB))
            A(hb_cell(s, bg, fg, sep))
            if s:
                te += s['exp']
                tg += s['got']
        rate = min(1.0, tg / float(te)) if te else None
        online = rate is not None and rate >= 0.5
        A('<td class="tot sep">%s<span style="display:block;font-weight:400;font-size:10px">%d/%d 少 %d</span></td>' % (
            pct(rate), tg, te, max(0, te - tg)))
        A('</tr>')
    A('</tbody></table>')
    # 汇总表
    A('<h2 class="tb">二、基站全天汇总</h2>')
    A('<table><thead><tr><th class="hdr">基站</th><th class="hdr">周期</th>'
      '<th class="hdr">应收</th><th class="hdr">实收</th><th class="hdr">少收</th>'
      '<th class="hdr">完整度</th><th class="hdr">在线时段</th></tr></thead><tbody>')
    for st in stations:
        a = res['AGG'][(st, MODE_HB)]
        hot = not (a['rate'] is not None and a['rate'] >= 0.5)
        A('<tr><td class="hour">%s</td><td>%ds</td><td class="num">%d</td>'
          '<td class="num">%d</td><td class="num %s">%d</td>'
          '<td class="num %s">%s</td><td class="num">%d/%d</td></tr>' % (
              html.escape(st), a['period_s'], a['exp'], a['got'],
              'hot' if hot else '', a['miss'], 'hot' if hot else '',
              pct(a['rate']), a['online'], a['total']))
    A('</tbody></table>')
    A('<div class="note">· 应收基准取该时段日志整体覆盖（满小时约 3585 秒），'
      '不用单个基站自己的活跃跨度——否则基站离线时跨度缩短、缺口被掩盖成 100%。<br>'
      '· 少收 = 应收 − 实收；此缺口为<b>基站的上报缺失</b>，不是网络传输丢包。<br>'
      '· <b>在线判定：实收 ≥ 应收的一半（50%%）即算在线</b>，不足半标红。'
      '不满 1 小时的时段按真实覆盖秒数算应收，不剔除。</div>')
    A('</div></body></html>')
    return '\n'.join(L)


def write_csv_hb(res, path):
    """基站心跳完整度 CSV：汇总 + 逐小时。"""
    with open(path, 'w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f)
        w.writerow(['类型', '基站', '时段', '周期秒', '应收', '实收', '少收',
                    '完整度', '在线', '覆盖分钟'])
        for st in res['stations']:
            a = res['AGG'][(st, MODE_HB)]
            on = '是' if (a['rate'] is not None and a['rate'] >= 0.5) else '否'
            w.writerow(['汇总', st, '-', a['period_s'], a['exp'], a['got'],
                        a['miss'], pct(a['rate']), '%d/%d' % (a['online'], a['total']), ''])
        for st in res['stations']:
            for per in res['periods']:
                s = res['S'].get((st, per, MODE_HB))
                if not s:
                    continue
                w.writerow(['逐小时', st, per, s['period_s'], s['exp'], s['got'],
                            s['miss'], pct(s['rate']),
                            '是' if s['online'] else '否', round(s['cov'] / 60.0, 1)])


def export_name_hb(res, suffix):
    """完整度导出名：月_日_时to月_日_时_心跳完整度+后缀。"""
    def short(p):
        try:
            d, h = p.split('_')
            return '%s_%s_%s' % (d[4:6], d[6:8], h)
        except Exception:
            return p
    start, end = _period_range(res.get('selected'))
    pers = sorted(res['periods'])
    if start or end:
        span = ('%sto%s' % (short(start), short(end))
                if start and end and start != end else short(start or end))
    elif not pers:
        span = 'all'
    elif len(pers) == 1:
        span = short(pers[0])
    else:
        span = '%sto%s' % (short(pers[0]), short(pers[-1]))
    return '%s_%s%s' % (span, '心跳完整度', suffix)


def write_csv(res, path):
    cfg = res['cfg']
    tag = cfg['tag']
    label = cfg['label']
    split = cfg.get('split', False)
    with open(path, 'w', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f)
        w.writerow(['类型', '标签', '基站', '时段', '应收', '实收', '缺失', '丢包率', 'RSSI',
                    'k0应收', 'k0实收', 'k0丢包', 'k6应收', 'k6实收', 'k6丢包'])
        for st in res['stations']:
            a = res['AGG'][(st, tag)]
            ext = ([a['exp0'], a['got0'], pct(a['rate0']),
                    a['exp6'], a['got6'], pct(a['rate6'])] if split else [''] * 6)
            w.writerow(['汇总', label, st, '-', a['exp'], a['got'], a['miss'],
                        pct(a['rate']), a['sig'] if a['sig'] is not None else ''] + ext)
        for st in res['stations']:
            for per in res['periods']:
                s = res['S'].get((st, per, tag))
                if not s or not s['exp']:
                    continue
                ext = ([s['exp0'], s['got0'], pct(s['rate0']),
                        s['exp6'], s['got6'], pct(s['rate6'])] if split else [''] * 6)
                w.writerow(['逐小时', label, st, per, s['exp'], s['got'], s['miss'],
                            pct(s['rate']), s['sig'] if s['sig'] is not None else ''] + ext)
        # 多端互补行（每完整小时一行）
        for per in res['periods']:
            c = res['COMP'].get(per)
            if not c:
                continue
            ext = ([c['exp0'], c['got0'], pct(c['rate0']),
                    c['exp6'], c['got6'], pct(c['rate6'])] if split else [''] * 6)
            w.writerow(['多端互补', label, '%d端并集' % len(res['stations']), per,
                        c['exp'], c['got'], c['miss'], pct(c['rate']), ''] + ext)


# ==== 信号强度报表（每分钟平均 RSSI，每小时一张折线图，每标签一条线）====
SIG_COLORS = ['#EA580C', '#2563EB', '#16A34A', '#9333EA', '#0891B2', '#DB2777',
              '#B45309', '#6D28D9']


def export_name_sig(items, suffix='信号强度.html'):
    """信号强度报表为多标签合并导出，文件名不带单一标签号。"""
    res = items[0][1]

    def short(p):
        try:
            d, h = p.split('_')
            return '%s_%s_%s' % (d[4:6], d[6:8], h)
        except Exception:
            return p

    start, end = _period_range(res.get('selected'))
    pers = sorted({p for _t, r in items for p in r['periods']})
    if start or end:
        span = ('%sto%s' % (short(start), short(end))
                if start and end and start != end else short(start or end))
    elif not pers:
        span = 'all'
    elif len(pers) == 1:
        span = short(pers[0])
    else:
        span = '%sto%s' % (short(pers[0]), short(pers[-1]))
    return '%s_%s' % (span, suffix)


def _sig_series(items, per):
    """某小时：{tag: {minute: 平均RSSI}}；跨勾选基站按包数加权合并。"""
    series = {}
    for tag, res in items:
        acc = {}
        for st in res['stations']:
            s = res['S'].get((st, per, tag))
            if not s:
                continue
            for mi, (sm, cnt) in s.get('sigmin', {}).items():
                b = acc.get(mi)
                if b is None:
                    acc[mi] = [sm, cnt]
                else:
                    b[0] += sm
                    b[1] += cnt
        series[tag] = {mi: sm / float(cnt) for mi, (sm, cnt) in acc.items() if cnt}
    return series


def _sig_chart_svg(per, series, tags, ymin, ymax):
    """单小时折线图：横轴 0-59 分，纵轴 RSSI(dBm)，每标签一条线。"""
    W, H = 1100, 280
    L, R, T, B = 66, 24, 30, 46
    pw, ph = W - L - R, H - T - B

    def X(mi):
        return L + pw * mi / 59.0

    def Y(v):
        return T + ph * (ymax - v) / float(ymax - ymin)

    o = ['<svg viewBox="0 0 %d %d" width="100%%" role="img" '
         'aria-label="%s 每分钟平均信号强度">' % (W, H, html.escape(fmt_period(per)))]
    # 水平网格 + Y 刻度
    for i in range(6):
        v = ymin + (ymax - ymin) * i / 5.0
        y = Y(v)
        o.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#e3e9ef" stroke-width="1"/>'
                 % (L, y, W - R, y))
        o.append('<text x="%d" y="%.1f" text-anchor="end" font-size="11" fill="#7a8794">%d</text>'
                 % (L - 9, y + 4, int(round(v))))
    # 垂直网格 + X 刻度（每 5 分钟）
    for mi in range(0, 60, 5):
        x = X(mi)
        o.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%.1f" stroke="#eef2f6" stroke-width="1"/>'
                 % (x, T, x, T + ph))
        o.append('<text x="%.1f" y="%d" text-anchor="middle" font-size="11" fill="#7a8794">%d</text>'
                 % (x, H - B + 18, mi))
    o.append('<text x="%d" y="%d" text-anchor="middle" font-size="11" fill="#5a6b7b">分钟（整点 00~59）</text>'
             % (L + pw / 2, H - 6))
    o.append('<text x="14" y="%d" text-anchor="middle" font-size="11" fill="#5a6b7b" '
             'transform="rotate(-90 14 %d)">RSSI (dBm)</text>' % (T + ph / 2, T + ph / 2))
    # 每个标签一条折线；缺分钟则断开
    for idx, tag in enumerate(tags):
        d = series.get(tag, {})
        color = SIG_COLORS[idx % len(SIG_COLORS)]
        segs, cur = [], []
        for mi in range(60):
            if mi in d:
                cur.append((X(mi), Y(d[mi]), mi, d[mi]))
            else:
                if cur:
                    segs.append(cur)
                    cur = []
        if cur:
            segs.append(cur)
        for seg in segs:
            if len(seg) >= 2:
                pts = ' '.join('%.1f,%.1f' % (p[0], p[1]) for p in seg)
                o.append('<polyline points="%s" fill="none" stroke="%s" stroke-width="2" '
                         'stroke-linejoin="round"/>' % (pts, color))
            for x, y, mi, val in seg:
                o.append('<circle cx="%.1f" cy="%.1f" r="2.6" fill="%s"><title>%s · %02d分 %.1f dBm</title></circle>'
                         % (x, y, color, html.escape(tag), mi, val))
    o.append('</svg>')
    return '\n'.join(o)


def build_signal_html(items):
    """信号强度报表：每小时一张折线图，每个导出标签占一条线。
    items = [(tag, res), ...]，res 已按勾选基站做过子集。"""
    if not items:
        raise ValueError('没有可导出的信号强度数据。')
    base = items[0][1]
    periods = sorted({p for _t, r in items for p in r['periods']})
    tags = [t for t, _r in items]

    series_by_per = {}
    allv = []
    for per in periods:
        ss = _sig_series(items, per)
        series_by_per[per] = ss
        for tag in tags:
            allv.extend(ss.get(tag, {}).values())
    if allv:
        lo, hi = min(allv), max(allv)
    else:
        lo, hi = -95.0, -45.0
    ymin = int(math.floor((lo - 3) / 5.0) * 5)
    ymax = int(math.ceil((hi + 3) / 5.0) * 5)
    if ymax - ymin < 10:
        ymin -= 5
        ymax += 5

    L = []
    A = L.append
    A('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">')
    A('<title>%s · 信号强度报表</title>' % html.escape(os.path.basename(base['root'])))
    A('<style>')
    A('body{font-family:"Microsoft YaHei",Arial,sans-serif;font-size:13px;color:#2c3e50;margin:20px;background:#f4f6f9}')
    A('.wrap{max-width:1200px;margin:0 auto;background:#fff;border-radius:8px;padding:20px 26px}')
    A('h1{font-size:19px;margin:0 0 6px;color:#22303f}')
    A('h2.tb{font-size:15px;margin:22px 0 10px;color:#22303f;border-left:4px solid #455a64;padding-left:9px}')
    A('h3.per{font-size:13px;margin:20px 0 6px;color:#34495e;font-weight:600}')
    A('.sub{font-size:12px;color:#5a6b7b;line-height:1.9;margin-bottom:12px}')
    A('.chart{border:1px solid #e3e9ef;border-radius:6px;padding:8px 10px 4px;background:#fcfdfe}')
    A('.legend{display:flex;flex-wrap:wrap;gap:14px;margin:10px 0 4px;font-size:12px}')
    A('.legend span{display:inline-flex;align-items:center;gap:6px}')
    A('.legend i{width:16px;height:3px;border-radius:2px;display:inline-block}')
    A('.note{font-size:12px;color:#5a6b7b;line-height:1.9;background:#f7fafc;border:1px solid #dde6ef;'
      'padding:10px 14px;border-radius:5px;margin-top:18px}')
    A('</style></head><body><div class="wrap">')
    A('<h1>%s · 信号强度报表</h1>' % html.escape(os.path.basename(base['root'])))
    A('<div class="sub">分析范围 <b>%s</b>｜快照 <b>%s</b>｜数据源 <b>%s</b>。'
      '每小时一张图，横轴为小时内分钟（00~59），纵轴为每分钟平均 RSSI（dBm），'
      '每个勾选标签一条折线（跨勾选基站按包数加权）。</div>' % (
          html.escape(_range_text(base)),
          dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
          html.escape(base['root'])))
    A('<div class="legend">')
    for idx, tag in enumerate(tags):
        res = next(r for t, r in items if t == tag)
        label = res['cfg'].get('label') or tag
        A('<span><i style="background:%s"></i>%s（%s）</span>' % (
            SIG_COLORS[idx % len(SIG_COLORS)], html.escape(label), html.escape(tag)))
    A('</div>')
    A('<h2 class="tb">一、每小时信号强度（每分钟平均 RSSI）</h2>')
    if not periods:
        A('<div class="note">没有覆盖满 1 小时的结果段，无法绘制信号强度曲线。</div>')
    for per in periods:
        A('<h3 class="per">%s</h3>' % html.escape(fmt_period(per)))
        A('<div class="chart">')
        A(_sig_chart_svg(per, series_by_per[per], tags, ymin, ymax))
        A('</div>')
    A('<div class="note">· 每分钟平均 RSSI = 该分钟内实收包 RSSI 的算术平均；'
      '某标签某分钟无实收包则该点留空、折线断开。<br>'
      '· 勾选多个基站时，同一分钟按各站实收包数加权合并，反映该标签的整体接收强度。<br>'
      '· RSSI 越接近 0 越强，建议 ≥ -60 dBm；信号裕量不足会导致空口漏包。<br>'
      '· 不满 1 小时的日志段整段剔除，不参与绘图。</div>')
    A('</div></body></html>')
    return '\n'.join(L)


def _workarea_size(fallback):
    """Windows 工作区尺寸（不含任务栏）；非 Windows / 取值失败回退到传入的屏幕尺寸。"""
    try:
        import ctypes

        class RECT(ctypes.Structure):
            _fields_ = [('left', ctypes.c_long), ('top', ctypes.c_long),
                        ('right', ctypes.c_long), ('bottom', ctypes.c_long)]

        rc = RECT()
        spi = ctypes.windll.user32.SystemParametersInfoW
        spi.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
        spi.restype = ctypes.c_bool
        if spi(0x0030, 0, ctypes.byref(rc), 0):  # SPI_GETWORKAREA
            return rc.right - rc.left, rc.bottom - rc.top
    except Exception:
        pass
    return fallback


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('LogAnalyzer V%s — 基站日志分析' % VERSION)
        # 窗口标题栏图标：打包后从 _MEIPASS 取，源码运行时取脚本同目录
        try:
            icon_dir = getattr(sys, '_MEIPASS', BASE)
            icon_path = os.path.join(icon_dir, 'app.ico')
            if not os.path.isfile(icon_path):
                icon_path = os.path.join(BASE, 'app.ico')
            self.iconbitmap(icon_path)
        except Exception:
            pass  # 图标缺失时不影响启动
        # 固定窗口长宽（按用户截图 875x302 含标题栏 → 客户区约 875x264），居中不可拉伸
        sw, sh = _workarea_size((self.winfo_screenwidth(), self.winfo_screenheight()))
        self._win_w, self._win_h = 820, 264
        self.resizable(False, False)
        self.res = None
        self.results = {}           # 自动识别出的标签 -> 分析结果
        self.cur_cfg = make_cfg(T55)
        self._busy = False          # 分析线程是否在运行
        self._scanning = False      # 小时扫描线程是否在运行
        self._q = queue.Queue()     # 后台线程 → 主线程消息
        self._scan_after = None     # 目录输入防抖 timer
        self._det = False           # 进度条是否已切到 determinate

        # 三行输入区：标签列统一宽度、输入框左边缘对齐；分析按钮靠右
        self.frm = ttk.Frame(self)
        self.frm.pack(fill='x', padx=10, pady=(8, 4))
        ttk.Label(self.frm, text='日志目录:', width=10, anchor='w').pack(side='left')
        self.dir_var = tk.StringVar(value=os.path.join(BASE, 'logs'))
        ttk.Entry(self.frm, textvariable=self.dir_var, width=58).pack(side='left', padx=6, fill='x', expand=True)
        self.btn_analyze = ttk.Button(self.frm, text='开始分析', command=self.on_analyze)
        self.btn_analyze.pack(side='right')
        self.btn_browse = ttk.Button(self.frm, text='浏览…', command=self.on_browse)
        self.btn_browse.pack(side='right', padx=(0, 8))
        self.dir_var.trace('w', self.on_dir_change)

        # 起止时段紧跟日志目录：选完目录立刻看到/修改范围
        self.frm3 = ttk.Frame(self)
        self.frm3.pack(fill='x', padx=10, pady=4)
        ttk.Label(self.frm3, text='分析时段:', width=10, anchor='w').pack(side='left')
        ttk.Label(self.frm3, text='起始:').pack(side='left')
        self.start_var = tk.StringVar(value='全部')
        self.start_cb = ttk.Combobox(self.frm3, textvariable=self.start_var,
                                     state='readonly', width=18, values=('全部',))
        self.start_cb.pack(side='left', padx=(4, 8))
        ttk.Label(self.frm3, text='结束:').pack(side='left')
        self.end_var = tk.StringVar(value='全部')
        self.end_cb = ttk.Combobox(self.frm3, textvariable=self.end_var,
                                   state='readonly', width=18, values=('全部',))
        self.end_cb.pack(side='left', padx=(4, 8))
        self.range_var = tk.StringVar(value='「全部」=不限，闭区间')
        ttk.Label(self.frm3, textvariable=self.range_var,
                  foreground='#5a6b7b').pack(side='left')
        self.after(60, self.refresh_periods)

        self.status = tk.StringVar(value='就绪。选好日志目录后点「开始分析」，再导出报表查看结果。')
        ttk.Label(self, textvariable=self.status, foreground='#34495e').pack(fill='x', padx=10, pady=(0, 4))
        self.pb = ttk.Progressbar(self, orient='horizontal', mode='determinate', maximum=100)
        self.pb.pack(fill='x', padx=10, pady=(0, 6))

        # 分析完成后列出基站与标签供勾选；只影响导出范围，不改变分析口径
        export_bar = ttk.Frame(self)
        export_bar.pack(fill='x', padx=10, pady=(4, 2))
        export_bar.columnconfigure(0, weight=1, uniform='exp')
        export_bar.columnconfigure(1, weight=1, uniform='exp')
        self.st_frame = ttk.LabelFrame(export_bar, text='导出基站（勾选）')
        self.st_frame.grid(row=0, column=0, sticky='nsew', padx=(0, 4))
        self.tag_frame = ttk.LabelFrame(export_bar, text='导出标签（勾选）')
        self.tag_frame.grid(row=0, column=1, sticky='nsew', padx=(4, 0))
        self.st_vars = {}
        self.tag_vars = {}
        self._show_exports([], [])

        # 撑开中间留白，把按钮栏压到窗口底部（与截图布局一致）
        ttk.Frame(self).pack(fill='both', expand=True)

        bar = ttk.Frame(self)
        bar.pack(fill='x', padx=10, pady=(6, 8))
        self.bar = bar
        self.btn_html = ttk.Button(bar, text='导出 HTML 报表', command=self.on_html)
        self.btn_html.pack(side='left')
        self.btn_csv = ttk.Button(bar, text='导出 CSV', command=self.on_csv)
        self.btn_csv.pack(side='left', padx=8)
        self.btn_sig = ttk.Button(bar, text='信号强度', command=self.on_signal)
        self.btn_sig.pack(side='left')
        self.btn_update = ttk.Button(bar, text='检查更新', command=self.on_update)
        self.btn_update.pack(side='right')
        self.btn_history = ttk.Button(bar, text='版本记录', command=self.on_version_history)
        self.btn_history.pack(side='right', padx=(0, 8))

        # 固定尺寸，窗口在工作区居中
        self.update_idletasks()
        x = max(0, (sw - self._win_w) // 2)
        y = max(0, (sh - self._win_h) // 2)
        self.geometry('{}x{}+{}+{}'.format(self._win_w, self._win_h, x, y))

    def _show_exports(self, stations, tags):
        """分析完成后列出基站与标签复选框，两者默认都不选中。"""
        for w in self.st_frame.winfo_children():
            w.destroy()
        for w in self.tag_frame.winfo_children():
            w.destroy()
        self.st_vars = {}
        self.tag_vars = {}
        if not stations and not tags:
            ttk.Label(self.st_frame, text='分析完成后在此勾选基站。',
                      foreground='#5a6b7b').pack(anchor='w', padx=6, pady=3)
            ttk.Label(self.tag_frame, text='分析完成后在此勾选标签。',
                      foreground='#5a6b7b').pack(anchor='w', padx=6, pady=3)
            return
        for i, st in enumerate(stations):
            v = tk.BooleanVar(value=False)
            self.st_vars[st] = v
            ttk.Checkbutton(self.st_frame, text=st, variable=v).grid(
                row=i // 4, column=i % 4, sticky='w', padx=4, pady=2)
        if self.st_vars:
            n = len(self.st_vars)
            self.btn_all = ttk.Button(self.st_frame, text='全选', command=self._toggle_all)
            self.btn_all.grid(row=(n - 1) // 4, column=(n - 1) % 4 + 1,
                              sticky='w', padx=4, pady=2)
        for i, tag in enumerate(tags):
            v = tk.BooleanVar(value=False)
            self.tag_vars[tag] = v
            shown = '心跳完整度' if tag == MODE_HB else tag
            ttk.Checkbutton(self.tag_frame, text=shown, variable=v).grid(
                row=i // 4, column=i % 4, sticky='w', padx=4, pady=2)
        if self.tag_vars:
            n = len(self.tag_vars)
            self.btn_tag_all = ttk.Button(self.tag_frame, text='全选',
                                          command=self._toggle_tag_all)
            self.btn_tag_all.grid(row=(n - 1) // 4, column=(n - 1) % 4 + 1,
                                  sticky='w', padx=4, pady=2)
        self._fit_height()

    def _toggle_all(self):
        on = all(v.get() for v in self.st_vars.values())
        for v in self.st_vars.values():
            v.set(not on)
        self.btn_all.configure(text='全选' if on else '全不选')

    def _toggle_tag_all(self):
        on = all(v.get() for v in self.tag_vars.values())
        for v in self.tag_vars.values():
            v.set(not on)
        self.btn_tag_all.configure(text='全选' if on else '全不选')

    def _selected_stations(self):
        return [st for st, v in self.st_vars.items() if v.get()]

    def _selected_tags(self):
        return [t for t, v in self.tag_vars.items() if v.get()]

    def _fit_height(self):
        """基站多时适度增高窗口，宽度保持固定。"""
        self.update_idletasks()
        need = self.winfo_reqheight()
        if need <= self._win_h:
            return
        sw, sh = _workarea_size((self.winfo_screenwidth(), self.winfo_screenheight()))
        self._win_h = min(need + 12, sh - 60)
        x = max(0, (sw - self._win_w) // 2)
        y = max(0, (sh - self._win_h) // 2)
        self.geometry('{}x{}+{}+{}'.format(self._win_w, self._win_h, x, y))

    def on_dir_change(self, *args):
        """目录输入框变化：防抖 250ms 后异步扫描，避免逐字符输入时卡死。"""
        if self._scan_after is not None:
            try:
                self.after_cancel(self._scan_after)
            except Exception:
                pass
        self._scan_after = self.after(250, self.refresh_periods)

    def refresh_periods(self):
        """后台扫描当前日志目录的可用小时，完成后在主线程刷新下拉框。"""
        self._scan_after = None
        root = self.dir_var.get().strip()
        if not os.path.isdir(root):
            self.start_cb['values'] = ('全部',)
            self.end_cb['values'] = ('全部',)
            self.start_var.set('全部')
            self.end_var.set('全部')
            self.range_var.set('未找到可识别的日志时段')
            if not self._busy:
                self.status.set('目录不存在或不是日志目录：%s' % root)
            return
        if self._scanning:
            return
        self._scanning = True
        if not self._busy:
            self.status.set('正在扫描日志目录…')
        threading.Thread(target=self._scan_worker, args=(root,), daemon=True).start()
        self.after(60, self._poll)

    def _scan_worker(self, root):
        try:
            pers = scan_periods(root)
        except Exception:
            pers = []
        self._q.put(('periods', root, pers))

    def _apply_periods(self, root, pers):
        self._scanning = False
        # 扫描期间用户又改了目录：丢弃过期结果，重新扫
        if root != self.dir_var.get().strip():
            self.after(120, self.refresh_periods)
            return
        vals = ('全部',) + tuple(pers)
        self.start_cb['values'] = vals
        self.end_cb['values'] = vals
        if pers:
            # 选完目录立刻把日志实际覆盖的起止填好，并报出可能存在的小时数
            self.start_var.set(pers[0])
            self.end_var.set(pers[-1])
            self.range_var.set('日志 %s ~ %s ｜ %d 个小时段' % (
                _fmt_hour(pers[0]), _fmt_hour(pers[-1]), len(pers)))
        else:
            self.start_var.set('全部')
            self.end_var.set('全部')
            self.range_var.set('未找到可识别的日志时段')
        if not self._busy:
            if pers:
                self.status.set('就绪：日志 %s ~ %s，共 %d 个小时段；起止已自动填好，点「开始分析」即可。' % (
                    _fmt_hour(pers[0]), _fmt_hour(pers[-1]), len(pers)))
            else:
                self.status.set('该目录下没有可识别的日志时段。')

    def on_browse(self):
        d = filedialog.askdirectory(initialdir=self.dir_var.get() or BASE)
        if d:
            self.dir_var.set(d)
            self.refresh_periods()

    def on_analyze(self):
        if self._busy:
            return
        root = self.dir_var.get().strip()
        if not os.path.isdir(root):
            messagebox.showerror('错误', '目录不存在：%s' % root)
            return
        s = self.start_var.get().strip()
        e = self.end_var.get().strip()
        if s == '全部':
            s = None
        if e == '全部':
            e = None
        if s and e and s > e:
            messagebox.showerror('时段错误', '起始小时不能晚于结束小时。')
            return
        period = (s, e) if (s or e) else None

        # 后台跑分析：主线程只轮询消息队列，窗口不会假死
        self._busy = True
        self.res = None
        self.results = {}
        self._show_exports([], [])
        self._det = False
        self.btn_analyze.configure(state='disabled')
        self.btn_html.configure(state='disabled')
        self.btn_csv.configure(state='disabled')
        self.btn_sig.configure(state='disabled')
        self._set_inputs('disabled')
        self.status.set('正在扫描日志…')
        self.pb.stop()
        self.pb.configure(mode='indeterminate', maximum=100)
        self.pb['value'] = 0
        self.pb.start(12)
        threading.Thread(target=self._analyze_worker,
                         args=(root, period), daemon=True).start()
        self.after(60, self._poll)

    def _set_inputs(self, state):
        """分析期间锁住输入控件，避免结果与界面上的参数不一致。"""
        for fr in (self.frm, self.frm3):
            for w in fr.winfo_children():
                try:
                    w.configure(state=state)
                except Exception:
                    pass
        for cb in (self.start_cb, self.end_cb):
            try:
                cb.configure(state='readonly' if state == 'normal' else state)
            except Exception:
                pass

    def _analyze_worker(self, root, period):
        """自动识别：含心跳指令行的引擎日志→先算基站在线段，再按 55/53 标签丢包分析；
        普通日志→直接 55/53 标签丢包分析。两种模式导出的都是标签丢包报表。
        在线段：心跳完整度 >=50% 的「基站×小时」才算，离线段整段剔除。"""
        try:
            nfiles = len(find_logs(root))
        except Exception:
            nfiles = 0
        mode = detect_mode(root)
        online = None
        engine = (mode == 'hb')
        if engine:
            # 先算基站心跳完整度，得到 {(无横杠基站, 时段): 在线bool}
            try:
                hb = analyze_hb(root, period,
                                lambda done, _n: self._q.put(
                                    ('progress', done // 2 or 1, max(1, nfiles * 2))))
                online = hb_online_map(hb)
            except Exception as e:
                self._q.put(('done_multi', {}, ['心跳完整度: %s' % e]))
                return
        # 标签丢包：55 / 53 各自独立分析，某标签没有完整小时段就跳过
        tags = (T55, T53)
        total = max(1, nfiles * len(tags) * (2 if engine else 1))
        results, errs = {}, []
        for idx, tag in enumerate(tags):
            def cb(done, _n, base=idx):
                offset = base * nfiles
                if engine:
                    done = done // 2 + nfiles
                self._q.put(('progress', offset + done, total))
            try:
                res = analyze(root, make_cfg(tag), period, cb,
                              engine=engine, online=online)
                if res['stations']:
                    results[tag] = res
            except Exception as e:
                errs.append('%s: %s' % (tag, e))
        self._q.put(('done_multi', results, errs))

    def _poll(self):
        """主线程轮询：所有 UI 操作都在这里，后台线程绝不碰控件。"""
        while True:
            try:
                msg = self._q.get_nowait()
            except queue.Empty:
                break
            kind = msg[0]
            if kind == 'periods':
                self._apply_periods(msg[1], msg[2])
            elif kind == 'progress':
                if not self._det:
                    self.pb.stop()
                    self.pb.configure(mode='determinate', maximum=max(1, msg[2]))
                    self._det = True
                self.pb['value'] = msg[1]
                self.status.set('正在解析 %d/%d 个日志…' % (msg[1], msg[2]))
            elif kind == 'done':
                self._on_done(msg[1], msg[2])
                break
            elif kind == 'done_multi':
                self._on_done_multi(msg[1], msg[2])
                break
            elif kind == 'error':
                self._on_error(msg[2])
                break
            elif kind == 'update_ck':
                self._apply_update_ck(msg[1])
            elif kind == 'update_status':
                self._dl_source = msg[1]
                self.status.set(msg[1])
            elif kind == 'update_prog':
                done, total = msg[1], msg[2]
                self.pb.configure(maximum=max(1, total or 100))
                self.pb['value'] = done
                src = getattr(self, '_dl_source', '')
                self.status.set('%s — %.1f / %.1f MB' % (
                    src, done / 1048576.0, (total or done) / 1048576.0))
            elif kind == 'update_dl_done':
                self._apply_update_done(msg[1], msg[2])
                break
            elif kind == 'update_err':
                self._apply_update_err(msg[1])
                break
        if self._busy or self._scanning or getattr(self, '_updating', False):
            self.after(60, self._poll)

    def _finish_ui(self):
        self.pb.stop()
        self.pb.configure(mode='determinate', maximum=100)
        self._busy = False
        self._det = False
        self.btn_analyze.configure(state='normal')
        self.btn_html.configure(state='normal')
        self.btn_csv.configure(state='normal')
        self.btn_sig.configure(state='normal')
        self._set_inputs('normal')

    def _on_done(self, res, tag):
        self._finish_ui()
        self.pb['value'] = 100
        self.res = res
        self.results = {tag: res}
        self._show_exports(res['stations'], [tag])
        self.status.set('完成：标签 %s，%d 个日志，纳入 %d 基站 × %d 个完整小时；剔除不满1小时段 %d 个。勾选基站后导出报表。' % (
            tag, len(res['files']), len(res['stations']), len(res['periods']), len(res['excluded'])))

    def _on_done_multi(self, results, errs):
        self._finish_ui()
        self.pb['value'] = 100
        self.results = results
        self.res = next(iter(results.values()), None)
        tags = list(results.keys())
        stations = sorted(set(st for r in results.values() for st in r['stations']))
        self._show_exports(stations, tags)
        if not results:
            messagebox.showerror('解析失败', '没有分析出可用结果。\n' + '\n'.join(errs[:5]))
            self.status.set('解析失败：没有完整小时段的结果。')
            return
        nfiles = max((len(r['files']) for r in results.values()), default=0)
        nper = max((len(r['periods']) for r in results.values()), default=0)
        nex = max((len(r['excluded']) for r in results.values()), default=0)
        if MODE_HB in results:
            # 兼容旧结果：直接给完整度提示
            r = results[MODE_HB]
            off = sum(1 for st in r['stations']
                      if r['AGG'].get((st, MODE_HB), {}).get('online', 0)
                      < r['AGG'].get((st, MODE_HB), {}).get('total', 0))
            self.status.set('完成：基站心跳完整度，%d 个日志，%d 基站 × %d 小时；'
                            '离线(不足半)基站 %d 个。勾选基站后导出。' % (
                                nfiles, len(stations), nper, off))
        else:
            extra = ''
            if any(x[2] < 0 for r in results.values() for x in r['excluded']):
                noff = sum(1 for r in results.values()
                           for x in r['excluded'] if x[2] < 0)
                extra = '；基站离线剔除 %d 段' % noff
            self.status.set('完成：识别 %d 个标签，%d 个日志，%d 基站 × %d 个完整小时；'
                            '剔除段 %d 个%s。勾选基站与标签后导出。' % (
                                len(tags), nfiles, len(stations), nper, nex, extra))
        if errs:
            self.status.set(self.status.get() + ' 跳过：' + '; '.join(errs[:2]))

    def _on_error(self, err):
        self.pb['value'] = 0
        self._finish_ui()
        self.status.set('解析失败')
        messagebox.showerror('解析失败', err)

    def _check(self):
        if not self.res:
            messagebox.showwarning('提示', '请先点「开始分析」。')
            return False
        return True

    def _export_items(self):
        """按勾选标签与基站生成 [(tag, res), ...]；两者至少各选一个。"""
        if not self.results:
            messagebox.showwarning('提示', '请先点「开始分析」。')
            return None
        sts = self._selected_stations()
        tags = self._selected_tags()
        if not sts:
            messagebox.showwarning('提示', '请至少勾选一个基站。')
            return None
        if not tags:
            messagebox.showwarning('提示', '请至少勾选一个标签。')
            return None
        items = []
        for tag in tags:
            res = self.results.get(tag)
            if not res:
                continue
            if res.get('mode') == 'hb':
                sub = res if len(sts) == len(res['stations']) else subset_hb(res, sts)
            else:
                sub = res if len(sts) == len(res['stations']) else subset_res(res, sts)
            items.append((tag, sub))
        return items or None

    def on_html(self):
        items = self._export_items()
        if not items:
            return
        try:
            written = []
            if len(items) == 1:
                res = items[0][1]
                name = (export_name_hb(res, '分析.html') if res.get('mode') == 'hb'
                        else export_name(res, '标签丢包分析.html'))
                p = filedialog.asksaveasfilename(
                    title='保存 HTML 报表', defaultextension='.html',
                    initialfile=name,
                    filetypes=[('HTML 文件', '*.html')], initialdir=self.res['root'])
                if not p:
                    return
                with open(p, 'w', encoding='utf-8', newline='\n') as f:
                    f.write(build_html_hb(res) if res.get('mode') == 'hb' else build_html(res))
                written.append(p)
            else:
                d = filedialog.askdirectory(title='选择 HTML 保存目录',
                                            initialdir=self.res['root'])
                if not d:
                    return
                for tag, res in items:
                    name = (export_name_hb(res, '分析.html') if res.get('mode') == 'hb'
                            else export_name(res, '标签丢包分析.html'))
                    p = os.path.join(d, name)
                    with open(p, 'w', encoding='utf-8', newline='\n') as f:
                        f.write(build_html_hb(res) if res.get('mode') == 'hb' else build_html(res))
                    written.append(p)
            self.status.set('HTML 已导出 %d 份：%s' % (
                len(written), '；'.join(os.path.basename(x) for x in written[:3])))
        except Exception as e:
            messagebox.showerror('导出失败', str(e))

    def on_csv(self):
        items = self._export_items()
        if not items:
            return
        try:
            written = []
            if len(items) == 1:
                res = items[0][1]
                name = (export_name_hb(res, '明细.csv') if res.get('mode') == 'hb'
                        else export_name(res, '标签丢包明细.csv'))
                p = filedialog.asksaveasfilename(
                    title='保存 CSV', defaultextension='.csv',
                    initialfile=name,
                    filetypes=[('CSV 文件', '*.csv')], initialdir=self.res['root'])
                if not p:
                    return
                (write_csv_hb(res, p) if res.get('mode') == 'hb' else write_csv(res, p))
                written.append(p)
            else:
                d = filedialog.askdirectory(title='选择 CSV 保存目录',
                                            initialdir=self.res['root'])
                if not d:
                    return
                for tag, res in items:
                    name = (export_name_hb(res, '明细.csv') if res.get('mode') == 'hb'
                            else export_name(res, '标签丢包明细.csv'))
                    p = os.path.join(d, name)
                    (write_csv_hb(res, p) if res.get('mode') == 'hb' else write_csv(res, p))
                    written.append(p)
            self.status.set('CSV 已导出 %d 份：%s' % (
                len(written), '；'.join(os.path.basename(x) for x in written[:3])))
        except Exception as e:
            messagebox.showerror('导出失败', str(e))

    def on_signal(self):
        """信号强度报表：所有勾选标签合到一份 HTML，每小时一图、每标签一条折线。"""
        items = self._export_items()
        if not items:
            return
        # MODE_HB 无逐包 RSSI 序列，跳过并提示
        items = [(t, r) for t, r in items if t != MODE_HB]
        if not items:
            messagebox.showwarning('提示', '基站心跳完整度结果没有逐包 RSSI，无法绘制信号强度曲线。')
            return
        try:
            name = export_name_sig(items)
            p = filedialog.asksaveasfilename(
                title='保存信号强度报表', defaultextension='.html',
                initialfile=name, filetypes=[('HTML 文件', '*.html')],
                initialdir=self.res['root'])
            if not p:
                return
            with open(p, 'w', encoding='utf-8', newline='\n') as f:
                f.write(build_signal_html(items))
            self.status.set('信号强度报表已导出：%s（%d 标签 × %d 小时）' % (
                os.path.basename(p), len(items), max(len(r['periods']) for _t, r in items)))
        except Exception as e:
            messagebox.showerror('导出失败', str(e))

    # ---- 自动更新 ----
    def on_version_history(self):
        """弹窗显示版本更新记录。"""
        text = (
            'LogAnalyzer 版本记录\n'
            '────────────────────────\n'
            'V1.0.0  基础版本\n'
            'V1.0.1  放大柴犬图标；新增版本记录功能\n'
            'V1.0.2  调整界面布局：移除标签提示与退出按钮，\n'
            '        开始分析移至浏览右侧，按钮三列对齐，\n'
            '        日志目录输入框加宽\n'
            'V1.0.3  新增基站心跳完整度分析（自动识别引擎日志）：\n'
            '        按心跳周期算应收、实收过半算在线，\n'
            '        不满1小时按真实覆盖算，不剔除\n'
            'V1.0.4  引擎日志改为 55/53 标签丢包分析：\n'
            '        基站心跳完整度退居过滤条件，\n'
            '        离线(不足半)的基站时段整段剔除不算丢包，\n'
            '        在线段按满1小时、固定应收照常统计\n'
            'V1.0.5  新增「信号强度」报表：每小时一张折线图，\n'
            '        导出的每个标签占一条线，纵轴为每分钟\n'
            '        平均 RSSI，多基站按包数加权合并\n'
        )
        messagebox.showinfo('版本记录', text)

    def on_update(self):
        if getattr(self, '_updating', False):
            return
        if self._busy:
            messagebox.showwarning('提示', '分析正在进行，等分析完再更新。')
            return
        self._updating = True
        self._dl_total = 0
        self.btn_update.configure(state='disabled')
        self.status.set('正在检查更新…（GitHub Releases，超时 15 秒）')
        self.pb.stop()
        self.pb.configure(mode='indeterminate', maximum=100)
        self.pb['value'] = 0
        self.pb.start(12)
        threading.Thread(target=self._update_worker, daemon=True).start()
        self.after(60, self._poll)

    def _update_worker(self):
        try:
            info = check_update()
            self._q.put(('update_ck', info))
        except urllib.error.HTTPError as e:
            self._q.put(('update_err',
                         '检查失败：GitHub 返回 HTTP %s。若该仓库还没有 Release，先按发布步骤建一个。' % e.code))
        except Exception as e:
            self._q.put(('update_err', '检查更新失败：%s' % e))

    def _dl_worker(self, url, path, size=0):
        def cb(done, total):
            self._q.put(('update_prog', done, total))

        def st(msg):
            self._q.put(('update_status', msg))

        try:
            n = download_update(url, path, cb, expect_size=size, status=st)
            self._q.put(('update_dl_done', path, n))
        except Exception as e:
            self._q.put(('update_err', '下载失败：%s' % e))

    def _apply_update_ck(self, info):
        if not info['newer']:
            self.pb.stop()
            self.pb.configure(mode='determinate', maximum=100)
            self.pb['value'] = 0
            self._updating = False
            self.btn_update.configure(state='normal')
            self.status.set('已是最新版本 v%s（远端 %s）。' % (VERSION, info['tag']))
            return
        mb = '发现新版本 %s（当前 v%s），是否下载并更新？\n\n附件：%s（%.1f MB）' % (
            info['tag'], VERSION, info['name'], info['size'] / 1048576.0)
        if info['notes']:
            mb += '\n\n更新说明：\n%s' % info['notes']
        if not messagebox.askyesno('检查更新', mb):
            self.pb.stop()
            self.pb.configure(mode='determinate', maximum=100)
            self.pb['value'] = 0
            self._updating = False
            self.btn_update.configure(state='normal')
            self.status.set('已取消更新。')
            return
        # 确认下载
        self._det = False
        self.pb.stop()
        self.pb.configure(mode='determinate', maximum=100)
        self.pb['value'] = 0
        self.status.set('正在下载 %s…' % info['name'])
        dest = os.path.join(os.path.dirname(os.path.abspath(sys.executable)),
                            '%s.update.exe' % info['name'])
        threading.Thread(target=self._dl_worker,
                         args=(info['url'], dest, info['size']), daemon=True).start()

    def _apply_update_done(self, path, n):
        self.pb.stop()
        self.pb.configure(mode='determinate', maximum=100)
        self.pb['value'] = 100
        try:
            apply_update(path)
        except Exception as e:
            self._updating = False
            self.btn_update.configure(state='normal')
            messagebox.showerror('更新失败', '%s\n\n新程序已下载到：\n%s\n可手动替换。' % (e, path))
            self.status.set('下载完成但自动替换失败：%s' % e)
            return
        self.status.set('更新包已就绪，软件即将重启…')
        self.after(500, self.destroy)

    def _apply_update_err(self, msg):
        self.pb.stop()
        self.pb.configure(mode='determinate', maximum=100)
        self.pb['value'] = 0
        self._updating = False
        self.btn_update.configure(state='normal')
        self.status.set(msg)
        messagebox.showerror('检查更新', msg)


# ---------------- 自动更新（GitHub Releases） ----------------
def _ver_key(s):
    """把 'v1.2' / '1.2.0' / 'V01.03' 变成可比较的整数元组；
    去掉末尾的 0，让 v1.1 与 v1.1.0 视为同版本。"""
    nums = [int(x) for x in re.findall(r'\d+', str(s or ''))]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    return tuple(nums) if nums else (0,)


def check_update(timeout=15):
    """查询最新 Release。返回 dict(tag, url, size, notes, newer) 或抛异常。
    newer=True 表示远端版本高于本地 VERSION。"""
    req = urllib.request.Request(UPDATE_API, headers={
        'User-Agent': 'LogAnalyzer/%s' % VERSION,
        'Accept': 'application/vnd.github+json',
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode('utf-8'))
    assets = data.get('assets') or []
    exes = [a for a in assets if str(a.get('name', '')).lower().endswith('.exe')]
    if not exes:
        raise ValueError('最新 Release 里没有 .exe 附件。')
    # 优先名字含 LogAnalyzer 的，否则取第一个
    exes.sort(key=lambda a: ('loganalyzer' not in str(a.get('name', '')).lower(),
                              str(a.get('name', ''))))
    a = exes[0]
    tag = str(data.get('tag_name') or '')
    return dict(tag=tag, name=a.get('name', ''), url=a['browser_download_url'],
                size=int(a.get('size') or 0),
                notes=str(data.get('body') or '')[:400],
                newer=_ver_key(tag) > _ver_key(VERSION))


def _valid_exe(path, expect_size):
    """校验下载结果：必须是 PE 文件(MZ 头)且大小吻合，否则镜像可能返回了错误页/旧文件。"""
    if not os.path.isfile(path):
        return False
    if expect_size and os.path.getsize(path) != expect_size:
        return False
    try:
        with open(path, 'rb') as f:
            return f.read(2) == b'MZ'
    except OSError:
        return False


def download_update(url, dest, progress=None, timeout=60, expect_size=0, status=None):
    """多源下载：依次试国内镜像，最后回退 GitHub 原地址。
    progress(done, total)；status(msg) 可选，用于显示当前使用的源。
    每个源下载到 .part 并校验 PE 头 + 大小，失败自动切换，全部失败才抛异常。"""
    tmp = dest + '.part'
    urls = [(m + url, m.rstrip('/')) for m in UPDATE_MIRRORS]
    urls.append((url, 'GitHub'))  # 原地址兜底
    last_err = None
    for u, label in urls:
        if status:
            status('正在从 %s 下载…' % label)
        if progress:
            progress(0, expect_size)  # 换源时进度归零
        try:
            req = urllib.request.Request(u, headers={'User-Agent': 'LogAnalyzer/%s' % VERSION})
            with urllib.request.urlopen(req, timeout=timeout) as r, open(tmp, 'wb') as f:
                total = int(r.headers.get('Content-Length') or 0) or expect_size
                done = 0
                while True:
                    chunk = r.read(64 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total)
            if not _valid_exe(tmp, expect_size):
                raise ValueError('下载内容不是有效的 exe（镜像可能返回错误页或旧文件）')
            os.replace(tmp, dest)
            if status:
                status('下载完成（来源：%s）' % label)
            return done
        except Exception as e:
            last_err = e
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    raise RuntimeError('所有下载源均失败，最后一次错误：%s' % last_err)


def _write_update_bat(exe_path, new_path, pid, version=None):
    """生成自替换脚本：等旧 exe 可独占 → 移到历史备份 → 新 exe 就位 → 重启 → 删自己。
    关键修复（旧版三文件残留的根因）：
    1) 不用 PID 判断进程退出（不可靠），改以 `move OLD -> BAK` 是否成功判断——
       Windows 上运行中的 exe 无法被 move（但能被 copy），故 move 成功即进程真退出。
    2) giveup 分支绝不 pause（本 bat 以 CREATE_NO_WINDOW 启动，pause 会永久挂起，
       导致 update.exe / bak 残留），改成写失败日志到 temp 并删自身。
    3) 新包就位失败时把 BAK 回滚成 OLD，保证主 exe 始终可用。返回 bat 路径。"""
    ver = version or VERSION
    tmpdir = tempfile.gettempdir()
    bat = os.path.join(tmpdir, '_loganalyzer_update_%d.bat' % pid)
    exe_dir = os.path.dirname(exe_path).replace('\\', '/')
    log = '%s/loganalyzer_update_error.log' % tmpdir.replace('\\', '/')
    # 全部用绝对路径，bat 内容只用 ASCII，避免编码问题
    lines = [
        '@echo off',
        'set "OLD=%s"' % exe_path,
        'set "NEW=%s"' % new_path,
        'set "BASE=%s/LogAnalyzer.v%s.exe.bak"' % (exe_dir, ver),
        'set "LOG=%s"' % log,
        'set "BAK=%BASE%"',
        'if not exist "%BAK%" goto wait',
        'set /a N=0',
        ':next',
        'set /a N+=1',
        'set "BAK=%BASE%.%N%"',
        'if exist "%BAK%" if %N% LSS 99 goto next',
        ':wait',
        'set /a TRY=0',
        ':waitloop',
        'move /Y "%OLD%" "%BAK%" >nul 2>nul',
        'if not errorlevel 1 goto install',
        'set /a TRY+=1',
        'if %TRY% GTR 90 goto giveup',
        'ping -n 2 127.0.0.1 >nul',
        'goto waitloop',
        ':install',
        'move /Y "%NEW%" "%OLD%" >nul 2>nul',
        'if not errorlevel 1 goto done',
        'move /Y "%BAK%" "%OLD%" >nul 2>nul',
        'echo move NEW to OLD failed, rolled back at %DATE% %TIME% > "%LOG%"',
        'echo OLD=%OLD% >> "%LOG%"',
        'echo NEW=%NEW% >> "%LOG%"',
        'del "%~f0"',
        'exit /b 1',
        ':done',
        'start "" "%OLD%"',
        'del "%~f0"',
        'exit /b 0',
        ':giveup',
        'echo old exe still locked after timeout at %DATE% %TIME% > "%LOG%"',
        'echo OLD=%OLD% >> "%LOG%"',
        'echo NEW=%NEW% >> "%LOG%"',
        'del "%~f0"',
        'exit /b 1',
    ]
    with open(bat, 'w', encoding='ascii', newline='\r\n') as f:
        f.write('\r\n'.join(lines) + '\r\n')
    return bat


def apply_update(new_path):
    """启动自替换脚本并关闭当前进程。源码模式（未打包）不支持，抛异常。"""
    if not getattr(sys, 'frozen', False):
        raise ValueError('源码运行模式不支持自动替换自身，请用打包后的 exe 更新。')
    exe = os.path.abspath(sys.executable)
    bat = _write_update_bat(exe, os.path.abspath(new_path), os.getpid(), VERSION)
    subprocess.Popen(['cmd', '/c', bat],
                     creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    return bat


def main():
    app = App()
    app.mainloop()


if __name__ == '__main__':
    main()
