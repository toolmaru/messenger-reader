import ctypes, ctypes.wintypes as W, os, re, time, unicodedata

WINDOW, INPUT = "EVA_Window_Dblclk", "RICHEDIT50W"
HINTS = {"메시지 입력", "Enter a message"}
WM_GETTEXT, WM_GETTEXTLENGTH, EM_SETSEL, EM_REPLACESEL = 0x000D, 0x000E, 0x00B1, 0x00C2

u = ctypes.WinDLL("user32")
_ENUM = ctypes.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)
u.EnumWindows.argtypes = [_ENUM, W.LPARAM]
u.EnumChildWindows.argtypes = [W.HWND, _ENUM, W.LPARAM]
u.SendMessageTimeoutW.argtypes = [W.HWND, W.UINT, ctypes.c_size_t, ctypes.c_void_p, W.UINT, W.UINT, ctypes.POINTER(ctypes.c_size_t)]
u.SendMessageTimeoutW.restype = ctypes.c_size_t
for f in (u.IsWindowVisible, u.IsWindowEnabled, u.IsIconic, u.SetForegroundWindow):
    f.argtypes = [W.HWND]
u.ShowWindowAsync.argtypes = [W.HWND, ctypes.c_int]
u.GetWindowLongW.argtypes = [W.HWND, ctypes.c_int]
u.GetClassNameW.argtypes = u.GetWindowTextW.argtypes = [W.HWND, W.LPWSTR, ctypes.c_int]
u.GetParent.argtypes, u.GetParent.restype = [W.HWND], W.HWND
u.PostMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
u.GetWindowThreadProcessId.argtypes = [W.HWND, ctypes.POINTER(W.DWORD)]


class Stop(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def norm(t):
    return unicodedata.normalize("NFC", t).replace("\r\n", "\n").replace("\r", "\n").strip()


def _name(fn, h):
    b = ctypes.create_unicode_buffer(512)
    fn(h, b, 512)
    return b.value


def _list(enum, *a):
    out = []
    enum(*a, _ENUM(lambda h, _: out.append(h) or True), 0)
    return out


def _send(h, msg, w=0, l=None, ms=0):
    r = ctypes.c_size_t()
    if not u.SendMessageTimeoutW(h, msg, w, l, 0 if ms else 2, ms or 2000, ctypes.byref(r)):
        raise Stop("stuck", "카카오톡 창이 응답하지 않습니다.")
    return r.value


def read(h):
    n = _send(h, WM_GETTEXTLENGTH)
    b = ctypes.create_unicode_buffer(n + 1)
    _send(h, WM_GETTEXT, n + 1, ctypes.addressof(b))
    return norm(b.value)


def _pid(h):
    p = W.DWORD()
    u.GetWindowThreadProcessId(h, ctypes.byref(p))
    return p.value


def windows(pid, title):
    out = []
    for h in _list(u.EnumWindows):
        if u.IsWindowVisible(h) and _pid(h) == pid and _name(u.GetClassNameW, h) == WINDOW and norm(_name(u.GetWindowTextW, h)) == norm(title):
            box = [c for c in _list(u.EnumChildWindows, h) if _name(u.GetClassNameW, c).upper() == INPUT and u.IsWindowVisible(c)]
            if box:
                out.append((h, box))
    return out


def _put(box, text, ms=0):
    b = ctypes.create_unicode_buffer(text.replace("\n", "\r\n"))
    _send(box, EM_SETSEL, 0, -1, ms)
    _send(box, EM_REPLACESEL, 1, ctypes.addressof(b), ms)


def _wait(f, sec):
    end = time.monotonic() + sec
    while not (r := f()) and time.monotonic() < end:
        time.sleep(0.05)
    return r


def _on(c):
    return bool(u.GetWindowLongW(c, -16) & 0x10000000)


def login_window(pid):
    return any(_pid(h) == pid and _name(u.GetClassNameW, h) == "EVA_Window" and any(_name(u.GetClassNameW, c) == "Edit" for c in _list(u.EnumChildWindows, h)) for h in _list(u.EnumWindows))


def logged_in(pid):
    if login_window(pid):
        return False
    tops = [h for h in _list(u.EnumWindows) if _pid(h) == pid]
    return any(_on(c) and _name(u.GetWindowTextW, c).startswith(("OnlineMainView", "LockModeView")) for h in tops if _name(u.GetClassNameW, h) == WINDOW for c in _list(u.EnumChildWindows, h))


def shown(pid):
    return any(_pid(h) == pid and u.IsWindowVisible(h) and _name(u.GetClassNameW, h) == WINDOW and any(_name(u.GetWindowTextW, c).startswith("OnlineMainView") for c in _list(u.EnumChildWindows, h)) for h in _list(u.EnumWindows))


def age(pid):
    k = ctypes.WinDLL("kernel32")
    k.OpenProcess.restype, k.CloseHandle.argtypes, k.GetProcessTimes.argtypes = W.HANDLE, [W.HANDLE], [W.HANDLE, *[ctypes.POINTER(ctypes.c_uint64)] * 4]
    h, t = k.OpenProcess(0x1000, False, pid), [ctypes.c_uint64() for _ in range(4)]
    if not h:
        return 0
    ok = k.GetProcessTimes(h, *map(ctypes.byref, t))
    k.CloseHandle(h)
    return time.time() - (t[0].value / 1e7 - 11644473600) if ok else 0


def start():
    import winreg
    can = [os.path.join(os.environ.get(k, ""), "Kakao", "KakaoTalk", "KakaoTalk.exe") for k in ("ProgramFiles(x86)", "ProgramFiles")]
    try:
        m = re.match(r'"([^"]+\\KakaoTalk\.exe)"', winreg.QueryValue(winreg.HKEY_CLASSES_ROOT, r"kakaotalk\shell\open\command"), re.I)
        can += [m.group(1)] if m else []
    except OSError:
        pass
    exe = next((p for p in can if os.path.isabs(p) and os.path.isfile(p)), None)
    if not exe:
        raise Stop("off", "PC 카카오톡이 꺼져 있고, 설치된 위치를 찾지 못해 켜지 못했습니다.")
    os.startfile(exe)


def ready(find_pid, launch=start, sec=180, steady=1, old=60):
    good = lambda: logged_in(pid) and (shown(pid) or age(pid) > old)
    pid = find_pid()
    if pid and good():
        return pid, False
    if not pid or login_window(pid):
        launch()
    end, since = time.monotonic() + sec, None
    while time.monotonic() < end:
        pid = find_pid()
        if pid and good():
            since = since or time.monotonic()
            if time.monotonic() - since >= steady:
                return pid, True
        else:
            since = None
        time.sleep(0.3)
    raise Stop("off", "카카오톡에 로그인되지 않아 대화방을 열지 못했습니다.")


SLOW = 20000


def open_room(pid, title):
    tops = [h for h in _list(u.EnumWindows) if _pid(h) == pid]
    kids = [c for h in tops if _name(u.GetClassNameW, h) == WINDOW for c in _list(u.EnumChildWindows, h)]
    view = [c for c in kids if _name(u.GetWindowTextW, c).startswith("ChatRoomListView")]
    find = [c for c in kids if u.GetParent(c) in view and _name(u.GetClassNameW, c) == "Edit"]
    hits = [c for c in kids if u.GetParent(c) in view and _name(u.GetWindowTextW, c).startswith("SearchListCtrl")]
    if any(_name(u.GetWindowTextW, c).startswith("LockModeView") and _on(c) for c in kids):
        raise Stop("closed", "카카오톡이 잠겨 있어 이 대화방을 열지 못했습니다.")
    if len(find) != 1 or len(hits) != 1:
        raise Stop("closed", "카카오톡에서 이 대화방을 열지 못했습니다.")
    if read(find[0]) not in ("", norm(title)):
        raise Stop("closed", "카카오톡 채팅 목록에서 검색 중이라 이 대화방을 열지 않았습니다.")
    try:
        _put(find[0], title, SLOW)
        if not _wait(lambda: _on(hits[0]), 2):
            raise Stop("closed", "카카오톡에서 이 대화방을 찾지 못했습니다.")
        time.sleep(0.5)
        u.PostMessageW(find[0], 0x100, 13, 0x1C0001)
        u.PostMessageW(find[0], 0x101, 13, 0xC01C0001)
        if not _wait(lambda: windows(pid, title), 4):
            raise Stop("closed", "카카오톡에서 이 대화방을 열지 못했습니다.")
    finally:
        _put(find[0], "", SLOW)


def front(pid, title):
    found = windows(pid, title)
    if len(found) != 1:
        raise Stop("same" if found else "closed", "같은 이름의 대화방 창이 여러 개 열려 있어 어느 방인지 확실하지 않습니다." if found else "카카오톡에서 이 대화방을 열지 못했습니다.")
    h = found[0][0]
    if u.IsIconic(h):
        u.ShowWindowAsync(h, 9)
    u.SetForegroundWindow(h)


def paste(pid, title, text, was=""):
    text = norm(text)
    if not text:
        raise Stop("bad", "넣을 글이 없습니다.")
    found = windows(pid, title)
    if not found:
        raise Stop("closed", "카카오톡에 이 대화방 창이 열려 있지 않습니다.")
    if len(found) > 1 or len(found[0][1]) > 1:
        raise Stop("same", "같은 이름의 대화방 창이 여러 개 열려 있어 어느 방인지 확실하지 않습니다.")
    h, (box,) = found[0]
    if not u.IsWindowEnabled(h) or not u.IsWindowEnabled(box):
        raise Stop("stuck", "카카오톡의 이 대화방에 글을 입력할 수 없는 상태입니다.")
    now = read(box)
    if now == text:
        return
    if now and now not in HINTS and now != norm(was):
        raise Stop("draft", "카카오톡 입력칸에 쓰던 글이 있어 덮어쓰지 않았습니다.")
    _put(box, text)
    if read(box) != text:
        raise Stop("differ", "카카오톡 입력칸에 글이 그대로 들어가지 않았습니다. 입력칸을 확인해 주세요.")
