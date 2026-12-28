#!/bin/sh
# Builds the project that the scripted commands work on. Argument: the sandbox mount point.
set -eu
tree=$1
mkdir -p "$tree/work" "$tree/home" "$tree/tmp" "$tree/run"
export HOME="$tree/home"
cd "$tree/work"
mkdir -p app tests docs data logs scripts vendor deps build
printf 'name = "demo"\n' > app/__init__.py
printf 'def add(a, b):\n    return a + b\n\n\ndef sub(a, b):\n    return a - b\n' > app/calc.py
printf 'def greet(name):\n    return "hello " + name\n' > app/text.py
printf 'import unittest\n\nfrom app.calc import add\n\n\nclass CalcTest(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n' > tests/test_calc.py
: > tests/__init__.py
for i in 1 2 3 4 5 6 7 8 9; do printf '# Note %s\n\nTODO: write section %s.\n' $i $i > docs/note$i.md; done
seq 1 2000 > data/numbers.txt
printf 'id,value\n1,10\n2,20\n3,30\n' > data/table.csv
head -c 65536 /dev/zero > data/mapped.bin
printf '1.0.0\n' > VERSION
printf '# demo\n\nA small project.\n' > README.md
printf 'build/out.txt: VERSION\n\tcp VERSION build/out.txt\n' > Makefile
printf '#include <stdio.h>\nint main(void) { puts("ok"); return 0; }\n' > scripts/hello.c
printf '#!/bin/sh\necho run\n' > scripts/run.sh
printf '__pycache__/\nbuild/\ndeps/\nlogs/\n' > .gitignore

# A server that counts requests in memory. "save" makes it write a file.
cat > scripts/server.py <<'PY'
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen()
hits = []
while True:
    conn, _ = s.accept()
    word = conn.recv(100).decode()
    hits.append(word)
    if word == "save":
        with open("logs/server.log", "a") as log:
            log.write("saved %d\n" % len(hits))
    conn.sendall(str(len(hits)).encode())
    conn.close()
PY
cat > scripts/ask.py <<'PY'
import socket, sys
c = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
c.sendall(sys.argv[2].encode())
print(c.recv(100).decode())
PY
# Keeps a shared writable mapping of a file and writes one byte per signal.
cat > scripts/mapper.py <<'PY'
import mmap, os, signal
f = open("data/mapped.bin", "r+b")
os.fsync(f.fileno())
m = mmap.mmap(f.fileno(), 0)
count = 0
def poke(*_):
    global count
    count += 1
    m[100] = count
signal.signal(signal.SIGUSR1, poke)
poke()
while True:
    signal.pause()
PY
# Writes a file some time after it gets a signal, so long after its command.
cat > scripts/later.py <<'PY'
import signal, time
def work(*_):
    time.sleep(1)
    with open("logs/later.log", "a") as log:
        log.write("late\n")
signal.signal(signal.SIGUSR1, work)
while True:
    signal.pause()
PY
python3 - <<'PY'
import zipfile
with zipfile.ZipFile("vendor/leftpad-1.0-py3-none-any.whl", "w") as z:
    z.writestr("leftpad.py", "def pad(s, n):\n    return s.rjust(n)\n")
    z.writestr("leftpad-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: leftpad\nVersion: 1.0\n")
    z.writestr("leftpad-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nGenerator: hand\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    z.writestr("leftpad-1.0.dist-info/RECORD", "")
PY
tar -czf vendor/assets.tar.gz docs/note1.md data/table.csv
git init -q -b main
git config user.name fixture
git config user.email fixture@example.invalid
git config gc.auto 0
git config maintenance.auto false
git add -A
git commit -qm "initial project"
# Git rewrites its index on the next command when a file and the index share a
# timestamp. Settle that now, so that every run decides the same.
sleep 1
git update-index -q --really-refresh
touch .git/index
sync
