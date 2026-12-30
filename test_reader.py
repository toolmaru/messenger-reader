import os, struct, tempfile, unittest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import reader as R

KEY = bytes(range(32))


def lock(pg, no):
    iv = os.urandom(16)
    e = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
    return (os.urandom(16) if no == 1 else b"") + e.update(pg[16 if no == 1 else 0:4016]) + iv + bytes(64)


class T(unittest.TestCase):
    def test_wal(self):
        salt = b"SALTSALT"
        fr = lambda no, commit, s, ch: struct.pack(">II", no, commit) + s + bytes(8) + ch * 4096
        head = bytes(16) + salt + bytes(8)
        done, n = R.wal_pages(head + fr(1, 0, salt, b"a") + fr(2, 2, salt, b"b") + fr(2, 0, salt, b"c") + fr(1, 2, b"OLDSALT!", b"z"))
        self.assertEqual((n, {k: v[:1] for k, v in done.items()}), (2, {1: b"a", 2: b"b"}))
        self.assertEqual(R.wal_pages(b""), ({}, 0))

    def test_page_roundtrip(self):
        pg = b"SQLite format 3\x00" + b"\x10\x00\x01\x01" + R.TAIL + bytes(4072)
        self.assertEqual(R._page(KEY, lock(pg, 1), 1)[:4016], pg[:4016])
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x"); open(p, "wb").write(lock(pg, 1))
            self.assertEqual(R.match([os.urandom(32), KEY], {"x": p}), {"x": KEY})
            self.assertEqual(R.match([os.urandom(32)], {"x": p}), {})

    def test_room_id(self):
        for bad in ("../a", "1/2", "", "-1"):
            with self.assertRaises(R.Say):
                R.log_name(bad)

    def test_text(self):
        self.assertEqual(R.preview(16385, "x"), "삭제된 메시지입니다.")
        self.assertEqual(R.preview(2, ""), "사진")
        self.assertEqual(R.feed({"feedType": 2, "member": {"nickName": "철수"}}), "철수님이 나갔습니다.")
        self.assertEqual(R.http("http://k.kakaocdn.net/a"), "https://k.kakaocdn.net/a")
        self.assertEqual(R.http("file:///c:/a"), "")

    def test_dpapi(self):
        self.assertEqual(R._dpapi("CryptUnprotectData", R._dpapi("CryptProtectData", b"abc")), b"abc")

    def test_first_hit(self):
        rooms = {"1": ("김 철수", 50, 0), "2": ("동창 모임", 90, 0), "3": ("김철수 가게", 40, 0), "4": ("영희", 10, 0), "5": ("고정 방", 5, 1), "6": ("민수", 30, 0)}
        ppl = {7: ("cs", "김철수"), 8: ("영희", ""), 9: ("민수", None)}
        f = lambda r, m=(): R.first_hit(rooms, m, ppl, r)
        self.assertEqual([f("1"), f("3"), f("4")], [True, True, True])
        self.assertFalse(f("1", [("2", 7)]))
        self.assertFalse(f("6", [("5", 9)]))
        self.assertTrue(f("4", [("4", 8)]))

    def test_memory_keys(self):
        import ctypes
        k = ctypes.WinDLL("kernel32"); k.VirtualAlloc.restype = ctypes.c_void_p; k.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
        at, keys = k.VirtualAlloc(None, 4096, 0x3000, 4), [bytes((i * 7 + d) % 256 for i in range(32)) for d in (3, 90)]
        ctypes.memmove(at + 64, keys[0], 32); ctypes.memmove(at + 200, keys[1], 32)
        self.assertLessEqual(set(keys), R.memory_keys(os.getpid()))

    def test_find_keys(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"LOCALAPPDATA": d}):
            keys, need = [os.urandom(32) for _ in range(3)], {}
            for i, k in enumerate(keys):
                iv, plain = os.urandom(16), b"\x10\x00\x01\x01" + R.TAIL + bytes(8)
                e = R.Cipher(R.algorithms.AES(k), R.modes.CBC(iv)).encryptor()
                pg = bytearray(R.PAGE); pg[16:32] = e.update(plain[:16]); pg[R.PAGE - R.RESERVE:R.PAGE - R.RESERVE + 16] = iv
                p = os.path.join(d, f"f{i}"); need[f"f{i}"] = p
                with open(p, "wb") as h: h.write(pg)
            fill = [os.urandom(32) for _ in range(4)]
            real, n = R.match, []
            def stop(c, t):
                n.append(1)
                if len(n) == 2: raise KeyboardInterrupt
                return real(c, t)
            with mock.patch.object(R, "match", stop), self.assertRaises(KeyboardInterrupt):
                R.find_keys("me", [keys[0], fill[0], keys[1], fill[1]], need, 2)
            self.assertEqual(R.load_keys()["me"], {"f0": keys[0].hex()})
            self.assertEqual(R.find_keys("me", [*fill, *keys], need, 2), 2)
            self.assertEqual(R.load_keys()["me"], {f"f{i}": k.hex() for i, k in enumerate(keys)})

    def test_again(self):
        n = []
        def busy():
            n.append(1)
            if len(n) < 3: raise PermissionError
            return "됨"
        self.assertEqual(R.again(busy), "됨")
        with self.assertRaises(PermissionError):
            R.again(lambda: open(os.path.dirname(__file__), "rb"), 2)

    def test_paste_after_wait(self):
        import contextlib, paste as P
        from unittest import mock
        old = {"1": ("엄마", 50, 0), "2": ("철수", 40, 0)}
        def run(new):
            put, lists = [], iter([(old, []), (new, [])])
            con = mock.Mock(); con.execute.return_value = []
            with mock.patch.multiple(R, listing=lambda: next(lists), opened=lambda *a: contextlib.nullcontext(con), user_dir=lambda: ""), \
                 mock.patch.object(R.time, "sleep"), mock.patch.multiple(P, ready=lambda f: (1, True), windows=lambda *a: [1], paste=lambda *a: put.append(a[1])):
                try: R.cmd_paste({"room": "1", "text": "글"})
                except R.Say as e: put.append(e.code)
            return put
        self.assertEqual(run(old), ["엄마"])
        self.assertEqual(run({"1": ("어머니", 50, 0), "2": ("엄마", 60, 0)}), ["renamed"])
        self.assertEqual(run({**old, "3": ("엄마", 60, 0)}), ["same"])
        self.assertEqual(run({"9": ("다른 계정", 1, 0)}), ["noname"])


if __name__ == "__main__":
    unittest.main()
