"""열쇠 찾기 · 페이지 풀기의 바탕: GNh0/kakaotalk-pc-mcp (MIT · LICENSE)."""
import contextlib, ctypes, ctypes.wintypes as W, glob, json, os, re, sqlite3, struct, subprocess, sys, time, unicodedata, msvcrt

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PAGE, RESERVE, IV = 4096, 80, 16
TAIL = b"\x50\x40\x20\x20"
LIST, USERS, LINKS = "chat_data/chatListInfo.edb", "TalkUserDB.edb", "chat_data/openLinkListInfo.edb"


class Say(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def users_root():
    return os.path.join(os.environ["LOCALAPPDATA"], "Kakao", "KakaoTalk", "users")


def user_dir():
    c = [d for d in glob.glob(os.path.join(users_root(), "*")) if re.fullmatch(r"[0-9a-f]{40}", os.path.basename(d)) and os.path.isdir(os.path.join(d, "chat_data"))]
    if not c:
        raise Say("none", "이 컴퓨터에서 카카오톡 대화 저장소를 찾지 못했습니다. PC 카카오톡을 설치하고 로그인해 주세요.")
    def used(d):
        f = os.path.join(d, LIST)
        return max((os.path.getmtime(p) for p in (f, f + "-wal") if os.path.exists(p)), default=0)
    return max(c, key=used)


def files(root):
    out = {}
    for p in glob.glob(os.path.join(root, "chat_data", "chatLogs_*.edb")) + [os.path.join(root, f) for f in (LIST, USERS, LINKS)]:
        if os.path.exists(p):
            out[os.path.relpath(p, root).replace("\\", "/")] = p
    return out


def log_name(room):
    if not re.fullmatch(r"\d{1,20}", str(room)):
        raise Say("bad", "대화방 번호가 올바르지 않습니다.")
    return f"chat_data/chatLogs_{room}.edb"


class _Blob(ctypes.Structure):
    _fields_ = [("n", W.DWORD), ("p", ctypes.POINTER(ctypes.c_char))]


def _dpapi(name, data):
    src, out = _Blob(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char))), _Blob()
    if not getattr(ctypes.windll.crypt32, name)(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(out)):
        raise Say("keys", "저장해 둔 열쇠를 이 윈도우 계정으로 열지 못했습니다.")
    try:
        return ctypes.string_at(out.p, out.n)
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]
        free(ctypes.cast(out.p, ctypes.c_void_p))


def key_file():
    return os.path.join(os.environ["LOCALAPPDATA"], "messenger-reader", "keys.bin")


def again(fn, n=40):
    for i in range(n):
        try:
            return fn()
        except PermissionError:
            if i == n - 1:
                raise
            time.sleep(.05)


def load_keys():
    f = key_file()
    if not os.path.exists(f):
        return {}
    def read():
        with open(f, "rb") as h:
            return h.read()
    return json.loads(_dpapi("CryptUnprotectData", again(read)))


def save_keys(root, found):
    f = key_file()
    os.makedirs(os.path.dirname(f), exist_ok=True)
    with open(f + ".lock", "a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        try:
            allk = load_keys()
            mine = allk.setdefault(os.path.basename(root), {})
            new = sum(mine.get(n) != k.hex() for n, k in found.items())
            mine.update({n: k.hex() for n, k in found.items()})
            with open(f + ".tmp", "wb") as h:
                h.write(_dpapi("CryptProtectData", json.dumps(allk).encode()))
            again(lambda: os.replace(f + ".tmp", f))
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
    return new


def match(cands, targets):
    ids, ivs, cts = [], [], []
    for n, p in targets.items():
        with open(p, "rb") as f:
            pg = f.read(PAGE)
        if len(pg) == PAGE:
            ids.append(n); ivs.append(pg[PAGE - RESERVE:PAGE - RESERVE + IV]); cts.append(pg[16:32])
    found = {}
    if not ids:
        return found
    ct, iv, size = b"".join(cts), int.from_bytes(b"".join(ivs), "little"), 16 * len(ids)
    for c in cands:
        pt = (int.from_bytes(Cipher(algorithms.AES(c), modes.ECB()).decryptor().update(ct), "little") ^ iv).to_bytes(size, "little")
        pos = pt.find(TAIL)
        while pos != -1:
            i, off = divmod(pos, 16)
            h = pt[16 * i:16 * i + 4]
            if off == 4 and h[:2] == b"\x10\x00" and h[2] in (1, 2) and h[3] in (1, 2):
                found.setdefault(ids[i], c)
            pos = pt.find(TAIL, pos + 1)
        if len(found) == len(ids):
            break
    return found


def kakao_pid():
    out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq KakaoTalk.exe", "/FO", "CSV", "/NH"], capture_output=True, timeout=20, creationflags=0x08000000).stdout
    m = re.search(rb'"KakaoTalk\.exe","(\d+)"', out, re.I)
    return int(m.group(1)) if m else None


class _Mbi(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("abase", ctypes.c_void_p), ("aprot", W.DWORD), ("part", W.WORD), ("size", ctypes.c_size_t), ("state", W.DWORD), ("prot", W.DWORD), ("type", W.DWORD)]


def memory_keys(pid):
    import numpy as np
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = W.HANDLE
    k.CloseHandle.argtypes = [W.HANDLE]
    k.VirtualQueryEx.restype = ctypes.c_size_t
    k.VirtualQueryEx.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    k.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    h = k.OpenProcess(0x0410, False, pid)
    if not h:
        raise Say("deny", "실행 중인 카카오톡을 읽지 못했습니다. 카카오톡을 관리자 권한으로 켰다면 일반 권한으로 다시 켜 주세요.")
    cands = set()
    try:
        addr, m = 0, _Mbi()
        while addr < 0x7FFFFFFFFFFF and k.VirtualQueryEx(h, addr, ctypes.byref(m), ctypes.sizeof(m)):
            base, size = m.base or 0, m.size
            if m.state == 0x1000 and m.type == 0x20000 and m.prot & 0xFF == 4 and not m.prot & 0x100:
                for at in range(0, size, 1 << 25):
                    n = min((1 << 25) + 32, size - at)
                    buf, got = ctypes.create_string_buffer(n), ctypes.c_size_t()
                    if not k.ReadProcessMemory(h, base + at, buf, n, ctypes.byref(got)) or got.value < 32:
                        continue
                    b = buf.raw[:got.value]
                    w = np.sort(np.lib.stride_tricks.sliding_window_view(np.frombuffer(b, dtype=np.uint8), 32)[::8], axis=1)
                    for i in np.nonzero((np.diff(w, axis=1) != 0).sum(axis=1) >= 25)[0]:
                        cands.add(b[int(i) * 8:int(i) * 8 + 32])
            addr = base + max(size, PAGE)
    finally:
        k.CloseHandle(h)
    return cands


def _page(key, pg, no):
    d = Cipher(algorithms.AES(key), modes.CBC(pg[PAGE - RESERVE:PAGE - RESERVE + IV])).decryptor()
    return (b"SQLite format 3\x00" if no == 1 else b"") + d.update(pg[16 if no == 1 else 0:PAGE - RESERVE]) + pg[PAGE - RESERVE:]


def wal_pages(data):
    if len(data) < 32:
        return {}, 0
    salt, done, tmp, count, at = data[16:24], {}, {}, 0, 32
    while at + 24 + PAGE <= len(data):
        no, commit = struct.unpack(">II", data[at:at + 8])
        if data[at + 8:at + 16] != salt or not no:
            break
        tmp[no] = data[at + 24:at + 24 + PAGE]
        if commit:
            done.update(tmp); tmp = {}; count = commit
        at += 24 + PAGE
    return done, count


def image(path, key):
    with open(path, "rb") as f:
        data = f.read()
    wal, count = {}, 0
    if os.path.exists(path + "-wal"):
        with open(path + "-wal", "rb") as f:
            wal, count = wal_pages(f.read())
    out = bytearray()
    for no in range(1, (count or len(data) // PAGE) + 1):
        pg = wal.get(no) or data[(no - 1) * PAGE:no * PAGE]
        out += _page(key, pg, no) if len(pg) == PAGE else bytes(PAGE)
    if out[18:20] == b"\x02\x02":
        out[18:20] = b"\x01\x01"
    return bytes(out)


@contextlib.contextmanager
def opened(root, name):
    path, key = os.path.join(root, name), load_keys().get(os.path.basename(root), {}).get(name)
    if not os.path.exists(path):
        raise Say("gone", "이 컴퓨터의 카카오톡에 이 대화방의 저장 파일이 없습니다. 카카오톡에서 방을 한 번 열어 주세요.")
    if not key or not match([bytes.fromhex(key)], {name: path}):
        raise Say("locked", "이 대화방의 열쇠가 아직 없습니다.")
    for last in (False, True):
        con = sqlite3.connect(":memory:")
        try:
            con.deserialize(image(path, bytes.fromhex(key)))
            con.execute("select count(*) from sqlite_master").fetchone()
            con.row_factory = sqlite3.Row
            break
        except sqlite3.DatabaseError:
            con.close()
            if last:
                raise Say("busy", "카카오톡이 저장 파일을 고치는 중이라 읽지 못했습니다. 잠시 뒤 다시 시도해 주세요.")
    try:
        yield con
    finally:
        con.close()


KIND = {"DirectChat": "one", "MemoChat": "me", "MultiChat": "group", "OM": "open", "OD": "open", "PlusChat": "channel"}
LABEL = {2: "사진", 3: "동영상", 5: "음성 메시지", 6: "이모티콘", 12: "이모티콘", 16: "지도", 17: "프로필", 18: "파일", 20: "이모티콘", 22: "이모티콘", 25: "이모티콘", 27: "사진", 71: "알림톡", 100: "알림톡"}


def js(v):
    try:
        v = json.loads(v) if v else {}
        return v if isinstance(v, dict) else {}
    except (ValueError, TypeError):
        return {}


def http(u):
    return "https://" + u.split("://", 1)[1] if isinstance(u, str) and u.startswith(("http://", "https://")) else ""


def preview(kind, text):
    if (kind or 0) >= 16384:
        return "삭제된 메시지입니다."
    if kind == 0:
        return feed(js(text))
    return text or LABEL.get(kind, "")


def feed(f):
    who = [m.get("nickName", "") for m in [*(f.get("members") or []), *([f["member"]] if isinstance(f.get("member"), dict) else [])] if isinstance(m, dict)]
    who, by, t = ", ".join(w for w in who if w), (f.get("inviter") or {}).get("nickName", "") if isinstance(f.get("inviter"), dict) else "", f.get("feedType")
    if t == 1 and who:
        return f"{by}님이 {who}님을 초대했습니다." if by else f"{who}님이 초대되었습니다."
    if t == 2 and who:
        return f"{who}님이 나갔습니다."
    if t == 4 and who:
        return f"{who}님이 들어왔습니다."
    return "카카오톡 알림"


def people(root):
    try:
        with opened(root, USERS) as c:
            return {r[0]: {"name": (r[2] or r[1] or "").strip(), "pic": http(r[3])} for r in c.execute("select userId,nickName,friendNickName,profileImageUrl from talkUser")}
    except Say:
        return {}


def my_id(con):
    r = con.execute("select m.userId,count(*) n from chatMembers m join chatRoomList r on r.chatId=m.chatId where r.type in ('DirectChat','PlusChat') and r.directChatMemberId!=0 and m.userId!=r.directChatMemberId group by m.userId order by n desc limit 1").fetchone()
    return r[0] if r else 0


def cmd_status(q):
    root = user_dir()
    have = load_keys().get(os.path.basename(root), {})
    f = files(root)
    return {"running": bool(kakao_pid()), "list": LIST in have, "rooms": sum(n in have for n in f if "chatLogs_" in n), "files": sum("chatLogs_" in n for n in f)}


def find_keys(root, cands, need, step=100000):
    cands, need, new = list(cands), dict(need), 0
    for at in range(0, len(cands), step):
        got = match(cands[at:at + step], need)
        if got:
            new += save_keys(root, got)
            need = {n: p for n, p in need.items() if n not in got}
        if not need:
            break
    return new


def cmd_find(q):
    root = user_dir()
    have, f = load_keys().get(os.path.basename(root), {}), files(root)
    if q.get("room") and log_name(q["room"]) not in f:
        raise Say("gone", "카카오톡에서 이 대화방을 한 번 열어 주세요.")
    want = f if q.get("all") else {LIST, USERS, LINKS, *([log_name(q["room"])] if q.get("room") else [])}
    need = {n: p for n, p in f.items() if n in want and (n not in have or not match([bytes.fromhex(have[n])], {n: p}))}
    pid = kakao_pid()
    if not pid:
        raise Say("off", "PC 카카오톡이 꺼져 있습니다. 카카오톡을 켜고 로그인한 뒤 다시 눌러 주세요.")
    new = find_keys(root, memory_keys(pid), need) if need else 0
    st = cmd_status(q)
    if not st["list"]:
        raise Say("nolist", "카카오톡의 대화 목록을 읽을 열쇠를 찾지 못했습니다. 카카오톡에서 채팅 탭을 연 뒤 다시 눌러 주세요.")
    if q.get("room") and log_name(q["room"]) not in load_keys().get(os.path.basename(root), {}):
        raise Say("locked", "열쇠를 아직 찾지 못했습니다. 카카오톡에서 이 대화방을 연 상태로 다시 눌러 주세요.")
    return {**st, "new": new}


def cmd_rooms(q):
    root = user_dir()
    ppl, have, f = people(root), load_keys().get(os.path.basename(root), {}), files(root)
    links = {}
    try:
        with opened(root, LINKS) as c:
            links = {r[0]: http(r[1]) for r in c.execute("select linkId,linkImageUrl from openLinkList")}
    except Say:
        pass
    out = []
    with opened(root, LIST) as c:
        me, mem = my_id(c), {}
        for chat, user in c.execute("select chatId,userId from chatMembers"):
            if user != me and len(mem.setdefault(chat, [])) < 4 and ppl.get(user, {}).get("pic"):
                mem[chat].append(ppl[user]["pic"])
        for r in c.execute("select chatId,type,chatRoomTitle,activeMembersCount n,newMessageCount new,lastUpdatedAt at,lastChatMessage msg,lastChatMessageType mt,alarmOff,isFavorite,directChatMemberId d,linkId from chatRoomList"):
            name, kind = log_name(r["chatId"]), KIND.get(r["type"], "group")
            pics = [links[r["linkId"]]] if kind == "open" and links.get(r["linkId"]) else [ppl[r["d"]]["pic"]] if r["d"] and ppl.get(r["d"], {}).get("pic") else mem.get(r["chatId"], [])
            out.append({"id": str(r["chatId"]), "kind": kind, "title": r["chatRoomTitle"] or "(이름 없음)", "count": r["n"], "unread": r["new"] or 0, "at": r["at"] or 0, "last": preview(r["mt"], r["msg"])[:120], "mute": bool(r["alarmOff"]), "fav": bool(r["isFavorite"]), "pics": pics, "ready": name in have and name in f})
    out.sort(key=lambda x: (not x["fav"], -x["at"]))
    return {"rooms": out}


def pictures(kind, a):
    if kind == 2:
        return [{"thumb": http(a.get("thumbnailUrl")), "url": http(a.get("url")), "w": a.get("w"), "h": a.get("h")}]
    if kind == 27:
        big, small, w, h = (a.get(k) or [] for k in ("imageUrls", "thumbnailUrls", "wl", "hl"))
        return [{"thumb": http(small[i] if i < len(small) else u), "url": http(u), "w": w[i] if i < len(w) else 0, "h": h[i] if i < len(h) else 0} for i, u in enumerate(big)]
    return []


def cmd_messages(q):
    root, limit = user_dir(), max(1, min(int(q.get("limit") or 100), 300))
    ppl = people(root)
    with opened(root, LIST) as c:
        me, info = {my_id(c)}, c.execute("select type,directChatMemberId from chatRoomList where chatId=?", (int(q.get("room") or 0),)).fetchone()
        if info and info[0] == "OD" and info[1]:
            me |= {r[0] for r in c.execute("select userId from chatMembers where chatId=? and userId!=?", (int(q["room"]), info[1]))}
    before = int(q.get("before") or 0)
    with opened(root, log_name(q.get("room"))) as c:
        rows = c.execute("select logId,authorId,type,sendAt,message,attachement,deleted from chatLogs where ?=0 or logId<? order by logId desc limit ?", (before, before, limit + 1)).fetchall()
        if info and info[0] == "OM":
            me |= {r[0] for r in c.execute("select distinct authorId from chatLogs where write_on_pc!=0")}
        total = c.execute("select count(*) from chatLogs").fetchone()[0]
    out = []
    for r in reversed(rows[:limit]):
        t, a, p = r["type"], js(r["attachement"]), ppl.get(r["authorId"], {})
        m = {"id": str(r["logId"]), "at": r["sendAt"], "type": t, "me": r["authorId"] in me, "name": p.get("name") or "(알 수 없음)", "pic": p.get("pic", ""), "text": r["message"] or ""}
        if t >= 16384 or r["deleted"]:
            m.update(gone=True, text="삭제된 메시지입니다.")
        elif t == 0:
            m.update(feed=True, text=feed(js(r["message"])))
        elif t == 26:
            m["re"] = {"name": "나" if a.get("src_userId") in me else ppl.get(a.get("src_userId"), {}).get("name", ""), "text": preview(a.get("src_type"), a.get("src_message"))[:200]}
        else:
            m["pics"] = [x for x in pictures(t, a) if x["thumb"]]
            if t != 1:
                m["label"] = LABEL.get(t, "")
            if t == 18:
                m["file"] = {"name": str(a.get("name") or "파일"), "size": a.get("size") or a.get("s") or 0}
        out.append(m)
    return {"messages": out, "more": len(rows) > limit, "total": total}


def first_hit(rooms, members, people, room):
    key = lambda t: "".join(unicodedata.normalize("NFC", t or "").casefold().split())
    t, (_, at, _) = key(rooms[room][0]), rooms[room]
    near = {c for c, u in members if any(t in key(n) for n in people.get(u, ()))} | {c for c, r in rooms.items() if t in key(r[0])}
    return not any(c in rooms and (rooms[c][1] >= at or rooms[c][2]) for c in near - {room})


def listing():
    with opened(user_dir(), LIST) as c:
        rooms = {str(r[0]): (r[1] or "", r[2] or 0, r[3]) for r in c.execute("select chatId,chatRoomTitle,lastUpdatedAt,isFavorite from chatRoomList")}
        me = {my_id(c)} | {r[0] for r in c.execute("select m.userId from chatMembers m join chatRoomList r on r.chatId=m.chatId where r.type='OD' and r.directChatMemberId!=0 and m.userId!=r.directChatMemberId")}
        return rooms, [(str(r[0]), r[1]) for r in c.execute("select chatId,userId from chatMembers") if r[1] not in me]


def title_of(rooms, room):
    import paste as P
    title = rooms.get(room, ("",))[0]
    if not title:
        raise Say("noname", "이 대화방의 이름을 알 수 없어 카카오톡 창을 찾지 못했습니다.")
    if sum(P.norm(r[0]) == P.norm(title) for r in rooms.values()) > 1:
        raise Say("same", "이름이 같은 대화방이 여러 개라 어느 방인지 확실하지 않습니다.")
    return title


def at_room(q, act):
    import paste as P
    room = str(q.get("room"))
    rooms, members = listing()
    title = title_of(rooms, room)
    try:
        pid, waited = P.ready(kakao_pid)
        if waited:
            time.sleep(3)
            rooms, members = listing()
            if title_of(rooms, room) != title:
                raise Say("renamed", "기다리는 사이 대화방의 이름이 바뀌어 멈췄습니다.")
        if not P.windows(pid, title):
            with opened(user_dir(), USERS) as c:
                ppl = {}
                for r in c.execute("select userId,nickName,friendNickName from talkUser"):
                    ppl.setdefault(r[0], set()).update(r[1:])
            if not first_hit(rooms, members, ppl, room):
                raise Say("closed", "이 이름으로 검색하면 다른 대화방이 먼저 나와 자동으로 열지 않았습니다. 카카오톡에서 이 대화방을 열어 주세요.")
            P.open_room(pid, title)
        act(pid, title)
    except P.Stop as e:
        raise Say(e.code, str(e))
    return {}


def cmd_open(q):
    import paste as P
    return at_room(q, P.front)


def cmd_paste(q):
    import paste as P
    return at_room(q, lambda pid, title: P.paste(pid, title, str(q.get("text") or ""), str(q.get("was") or "")))


def cmd_import_keys(q):
    root = user_dir()
    with open(q["path"], encoding="utf-8") as f:
        c = {bytes.fromhex(x) for x in re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", f.read())}
    return {"new": save_keys(root, match(c, files(root)))}


CMDS = {"status": cmd_status, "find": cmd_find, "rooms": cmd_rooms, "messages": cmd_messages, "open": cmd_open, "paste": cmd_paste, "import-keys": cmd_import_keys}


def main():
    sys.stdin.reconfigure(encoding="utf-8"); sys.stdout.reconfigure(encoding="utf-8")
    try:
        q = json.loads(sys.stdin.read())
        res = {"ok": True, **CMDS[q["cmd"]](q)}
    except Say as e:
        res = {"ok": False, "code": e.code, "error": str(e)}
    json.dump(res, sys.stdout, ensure_ascii=False)


if __name__ == "__main__":
    main()
