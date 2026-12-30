import ctypes, ctypes.wintypes as W, os, threading, unittest
from unittest import mock
import paste as P

u, k = P.u, ctypes.WinDLL("kernel32")
PROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, W.HWND, W.UINT, W.WPARAM, W.LPARAM)
u.DefWindowProcW.argtypes, u.DefWindowProcW.restype = [W.HWND, W.UINT, W.WPARAM, W.LPARAM], ctypes.c_ssize_t
u.CreateWindowExW.argtypes, u.CreateWindowExW.restype = [W.DWORD, W.LPCWSTR, W.LPCWSTR, W.DWORD, *[ctypes.c_int] * 4, W.HWND, W.HMENU, W.HINSTANCE, W.LPVOID], W.HWND
u.SetWindowTextW.argtypes = [W.HWND, W.LPCWSTR]
keys, main = [], {}


@PROC
def proc(h, m, w, l):
    if m == 0x111 and w >> 16 == 0x300 and h == main.get("view"):
        u.ShowWindow(main["hits"], 5 if P._name(u.GetWindowTextW, main["find"]) not in ("", "없는 이름") else 0)
    return u.DefWindowProcW(h, m, w, l)


def fake_main():
    top = u.CreateWindowExW(0x08000080, P.WINDOW, "카카오톡", 0x90000000, -4000, -4000, 300, 300, None, None, None, None)
    main["top"] = top
    main["view"] = u.CreateWindowExW(0, P.WINDOW, "ChatRoomListView_0x1", 0x40000000, 0, 0, 300, 300, top, None, None, None)
    main["find"] = u.CreateWindowExW(0, "Edit", "", 0x50000000, 0, 0, 300, 30, main["view"], None, None, None)
    main["hits"] = u.CreateWindowExW(0, "Static", "SearchListCtrl_0x1", 0x40000000, 0, 30, 300, 200, main["view"], None, None, None)
    main["online"] = u.CreateWindowExW(0, "Static", "OnlineMainView_0x1", 0x50000000, 0, 0, 9, 9, top, None, None, None)
    main["lock"] = u.CreateWindowExW(0, "Static", "LockModeView_0x1", 0x40000000, 0, 0, 9, 9, top, None, None, None)


def fake_login():
    main["login"] = u.CreateWindowExW(0x08000080, "EVA_Window", "카카오톡", 0x80000000, -4000, -4000, 300, 300, None, None, None, None)
    u.CreateWindowExW(0, "Edit", "", 0x50000000, 0, 0, 90, 30, main["login"], None, None, None)


class WC(ctypes.Structure):
    _fields_ = [("style", W.UINT), ("proc", PROC), ("a", ctypes.c_int), ("b", ctypes.c_int), ("inst", W.HINSTANCE), ("icon", W.HANDLE), ("cur", W.HANDLE), ("bg", W.HANDLE), ("menu", W.LPCWSTR), ("name", W.LPCWSTR)]


def room(title, hint="메시지 입력"):
    h = u.CreateWindowExW(0x08000080, P.WINDOW, title, 0x90000000, -4000, -4000, 300, 300, None, None, None, None)
    e = u.CreateWindowExW(0, P.INPUT, hint, 0x50000004, 0, 200, 300, 90, h, None, None, None)
    assert h and e
    return h, e


class Paste(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ctypes.WinDLL("msftedit.dll"); cls.rooms, ready = {}, threading.Event()
        def run():
            wc = WC(proc=proc, name=P.WINDOW); u.RegisterClassW(ctypes.byref(wc)); wc.name = "EVA_Window"; u.RegisterClassW(ctypes.byref(wc))
            for key, title, hint in [("a", "엄마", "메시지 입력"), ("b", "철수", "쓰던 글"), ("c", "둘", ""), ("d", "둘", ""), ("e", "빈칸", "")]:
                cls.rooms[key] = room(title, hint)
            fake_main(); ready.set(); m = W.MSG(); main["tid"] = k.GetCurrentThreadId()
            while u.GetMessageW(ctypes.byref(m), None, 0, 0) > 0:
                if m.message == 0x100 and m.hWnd == main["find"]:
                    t = P._name(u.GetWindowTextW, m.hWnd); room("다른 방" if t == "엉뚱" else t); continue
                if m.message == 0x401: fake_login(); continue
                if m.message == 0x402: u.DestroyWindow(main.pop("login")); continue
                if m.message in (0x100, 0x102): keys.append(m.wParam)
                u.TranslateMessage(ctypes.byref(m)); u.DispatchMessageW(ctypes.byref(m))
        threading.Thread(target=run, daemon=True).start(); assert ready.wait(5)

    def code(self, *a):
        with self.assertRaises(P.Stop) as e: P.paste(os.getpid(), *a)
        return e.exception.code

    def test_paste(self):
        box, front = self.rooms["a"][1], u.GetForegroundWindow()
        P.paste(os.getpid(), "엄마", "잘 지내시죠? ㅎㅎ\n전화드릴게요(하트) 😀")
        self.assertEqual(P.read(box), "잘 지내시죠? ㅎㅎ\n전화드릴게요(하트) 😀")
        self.assertEqual(self.code("엄마", "다른 글"), "draft")
        P.paste(os.getpid(), "엄마", "고친 글", "잘 지내시죠? ㅎㅎ\n전화드릴게요(하트) 😀")
        self.assertEqual(P.read(box), "고친 글")
        P.paste(os.getpid(), "빈칸", "글")
        self.assertEqual(P.read(self.rooms["e"][1]), "글")
        self.assertEqual((keys, front), ([], u.GetForegroundWindow()))

    def test_open(self):
        pid, find = os.getpid(), main["find"]
        P.open_room(pid, "닫힌 방"); P.paste(pid, "닫힌 방", "새 글")
        self.assertEqual((P.read(P.windows(pid, "닫힌 방")[0][1][0]), P.read(find)), ("새 글", ""))
        def stop(t):
            with self.assertRaises(P.Stop) as e: P.open_room(pid, t)
            return e.exception.code, str(e.exception)
        self.assertIn("찾지 못했습니다", stop("없는 이름")[1])
        self.assertIn("열지 못했습니다", stop("엉뚱")[1])
        self.assertEqual(P.read(find), "")
        P._put(find, "남은 방"); P.open_room(pid, "남은 방"); self.assertEqual(P.read(find), "")
        P._put(find, "찾던 말"); self.assertIn("검색 중", stop("닫힌 방")[1]); self.assertEqual(P.read(find), "찾던 말"); P._put(find, "")
        u.ShowWindow(main["lock"], 5); self.assertIn("잠겨", stop("닫힌 방")[1]); u.ShowWindow(main["lock"], 0)

    def test_front(self):
        pid, h = os.getpid(), self.rooms["e"][0]
        with mock.patch.object(u, "SetForegroundWindow") as f:
            u.ShowWindow(h, 7); P.front(pid, "빈칸")
            self.assertTrue(P._wait(lambda: not u.IsIconic(h), 2)); f.assert_called_once_with(h)
            for t, want in [("둘", "same"), ("없는 방", "closed")]:
                with self.assertRaises(P.Stop) as e: P.front(pid, t)
                self.assertEqual(e.exception.code, want)
            f.assert_called_once()

    def test_ready(self):
        pid, on, ran = os.getpid(), main["online"], []
        no = lambda: self.fail("켜져 있으면 다시 켜지 않는다")
        self.assertEqual(P.ready(lambda: pid, no), (pid, False))
        post = lambda n: u.PostThreadMessageW(main["tid"], n, 0, 0)
        post(0x401); self.assertTrue(P._wait(lambda: P.login_window(pid), 2))
        with self.assertRaises(P.Stop) as e: P.ready(lambda: pid, lambda: ran.append(0), 0.7, old=0)
        self.assertEqual((e.exception.code, ran), ("off", [0])); ran.clear(); u.ShowWindow(on, 0)
        def done(): post(0x402); u.ShowWindow(on, 5)
        t = threading.Timer(1, done); t.start()
        self.assertEqual(P.ready(lambda: pid if ran else None, lambda: ran.append(1), 8, 0.5), (pid, True))
        self.assertEqual(ran, [1])
        u.ShowWindow(main["top"], 0)
        with self.assertRaises(P.Stop): P.ready(lambda: pid, no, 0.7, old=9999)
        self.assertEqual(P.ready(lambda: pid, no, old=0), (pid, False))
        u.ShowWindow(main["top"], 5)

    def test_stop(self):
        self.assertEqual(self.code("철수", "새 글"), "draft")
        self.assertEqual(P.read(self.rooms["b"][1]), "쓰던 글")
        self.assertEqual([self.code("둘", "글"), self.code("없는 방", "글"), self.code("빈칸", "  ")], ["same", "closed", "bad"])
        with self.assertRaises(P.Stop) as e: P.paste(os.getpid() + 1, "엄마", "글")
        self.assertEqual(e.exception.code, "closed")


if __name__ == "__main__":
    unittest.main()
