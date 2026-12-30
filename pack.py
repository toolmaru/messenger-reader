import hashlib, io, json, os, subprocess, sys, zipfile

EMBED = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
WHEELS = ["cryptography-51.0.1-cp311-abi3-win_amd64.whl", "cffi-2.0.0-cp312-cp312-win_amd64.whl", "pycparser-3.0-py3-none-any.whl", "numpy-2.1.3-cp312-cp312-win_amd64.whl"]
FILES = ["reader.py", "paste.py", "LICENSE"]
HERE = os.path.dirname(os.path.abspath(__file__))
SKIP = ("/tests/", "numpy/f2py/", "numpy/_core/include/", "numpy/distutils/", "numpy/typing/", "numpy/doc/", "numpy/random/lib/", "numpy/_core/lib/")


def main():
    embed, wheels, out = sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else HERE
    git = lambda *a: subprocess.run(["git", "-C", HERE, *a], capture_output=True, check=True).stdout
    data = open(embed, "rb").read()
    if hashlib.sha256(data).hexdigest() != EMBED:
        sys.exit("임베디드 파이썬이 공식 파일과 다릅니다.")
    ver = git("rev-parse", "--short", "HEAD").decode().strip()
    got = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        got.update({n: z.read(n) for n in z.namelist() if not n.endswith("/")})
    got["python312._pth"] = b"python312.zip\n.\nsite\n"
    for w in WHEELS:
        with zipfile.ZipFile(os.path.join(wheels, w)) as z:
            got.update({"site/" + n: z.read(n) for n in z.namelist() if not n.endswith(("/", ".pyi", ".lib", ".a")) and not any(s in "/" + n if s[0] == "/" else n.startswith(s) for s in SKIP) and ".data/scripts/" not in n})
    got.update({f: git("show", f"HEAD:{f}") for f in FILES})
    path = os.path.join(out, f"messenger-reader-{ver}.zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n in sorted(got):
            i = zipfile.ZipInfo(n, (2026, 1, 1, 0, 0, 0)); i.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(i, got[n])
    b = open(path, "rb").read()
    print(json.dumps({"ver": ver, "size": len(b), "sha256": hashlib.sha256(b).hexdigest(), "path": path}))


if __name__ == "__main__":
    main()
