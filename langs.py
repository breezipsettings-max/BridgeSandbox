"""Languages besides Python. They are locked in by the kernel: Landlock (only system folders and the job folder are visible,
so no /proc, no other chats' files) and seccomp (no internet sockets). If either cannot be set up, or a language fails a
test run inside the lock, it is not offered."""
import ctypes, os, platform, resource, shlex, shutil, signal, struct, subprocess, sys, tempfile

LUA = ('import sys\n'
       'from lupa.lua54 import LuaRuntime\n'
       'try: LuaRuntime(register_eval=False, register_builtins=False).execute(open("main.lua", encoding="utf-8").read())\n'
       'except Exception as e: sys.exit("lua: %s" % e)')

LANGS = {   # id: (name, file, programs needed, shell command, hello world)
    'javascript': ('JavaScript', 'main.js', ['node'], 'exec node --max-old-space-size=256 main.js', 'console.log(1)'),
    'typescript': ('TypeScript', 'main.ts', ['node'], 'exec node --experimental-strip-types --max-old-space-size=256 main.ts', 'const a: number = 1; console.log(a)'),
    'lua': ('Lua 5.4', 'main.lua', [sys.executable], 'exec %s -I -c %s' % (shlex.quote(sys.executable), shlex.quote(LUA)), 'print(1)'),
    'bash': ('Bash', 'main.sh', ['bash'], 'exec bash main.sh', 'echo 1'),
    'c': ('C', 'main.c', ['gcc'], 'gcc main.c -o app -lm && exec ./app', '#include <stdio.h>\nint main(){puts("1");}'),
    'cpp': ('C++', 'main.cpp', ['g++'], 'g++ main.cpp -o app && exec ./app', '#include <iostream>\nint main(){std::cout<<1;}'),
    'go': ('Go', 'main.go', ['go'], 'exec go run main.go', 'package main\nfunc main(){print(1)}'),
    'java': ('Java', 'Main.java', ['java'], 'exec java -Xmx256m -XX:+UseSerialGC Main.java', 'class Main{public static void main(String[] a){System.out.print(1);}}'),
    'ruby': ('Ruby', 'main.rb', ['ruby'], 'exec ruby main.rb', 'puts 1'),
    'php': ('PHP', 'main.php', ['php'], 'exec php main.php', '<?php echo 1;'),
    'perl': ('Perl', 'main.pl', ['perl'], 'exec perl main.pl', 'print 1'),
    'sql': ('SQL (SQLite)', 'main.sql', ['sqlite3'], 'exec sqlite3 -bail -box data.db < main.sql', 'select 1;'),
}
ALIASES = {'js': 'javascript', 'node': 'javascript', 'ts': 'typescript', 'sh': 'bash', 'shell': 'bash', 'c++': 'cpp', 'golang': 'go', 'rb': 'ruby', 'pl': 'perl', 'py': 'python', 'python3': 'python'}

libc = ctypes.CDLL(None, use_errno=True)
ARCH = {'x86_64': (0xC000003E, [101, 112, 272, 308, 310, 311, 425, 426, 427], 41),
        'aarch64': (0xC00000B7, [117, 157, 97, 268, 270, 271, 425, 426, 427], 198)}.get(platform.machine())

try:
    import nodejs_wheel
    NODE_DIR = os.path.join(os.path.dirname(nodejs_wheel.__file__), 'bin')
except ImportError:
    NODE_DIR = ''
PATH = ':'.join(p for p in (NODE_DIR, '/usr/local/bin', '/usr/bin', '/bin', '/usr/local/go/bin') if p)


def _must(result):
    if result < 0:
        raise OSError(ctypes.get_errno(), 'sandbox lock failed')
    return result


def _landlock(work):
    fd = _must(libc.syscall(444, ctypes.byref(ctypes.c_uint64(0x1FFF)), 8, 0))     # every file right of Landlock ABI 1
    read_exec, everything = 1 | 4 | 8, 0x1FFF
    rules = [(p, read_exec) for p in ('/usr', '/bin', '/lib', '/lib64', '/etc', '/opt', NODE_DIR and os.path.dirname(NODE_DIR))]
    rules += [(p, read_exec) for p in (sys.prefix, sys.base_prefix)]     # Python itself, for Lua
    rules += [('/dev/null', 2 | 4), ('/dev/urandom', 4), (work, everything)]
    for path, rights in rules:
        if path and os.path.exists(path):
            h = os.open(path, os.O_PATH)
            _must(libc.syscall(445, fd, 1, ctypes.byref(ctypes.create_string_buffer(struct.pack('=Qi', rights, h), 12)), 0))
            os.close(h)
    _must(libc.syscall(446, fd, 0))


def _seccomp():
    arch, banned, sock = ARCH
    ins = lambda code, k, jt=0, jf=0: struct.pack('HBBI', code, jt, jf, k)
    LD, JEQ, JGE, RET = 0x20, 0x15, 0x35, 0x06
    deny, allow = 0x00050001, 0x7FFF0000
    f = [ins(LD, 4), ins(JEQ, arch, 1, 0), ins(RET, 0x80000000), ins(LD, 0)]
    if platform.machine() == 'x86_64':
        f += [ins(JGE, 0x40000000, 0, 1), ins(RET, deny)]
    for n in banned:
        f += [ins(JEQ, n, 0, 1), ins(RET, deny)]
    f += [ins(JEQ, sock, 0, 3), ins(LD, 16), ins(JEQ, 1, 1, 0), ins(RET, deny), ins(RET, allow)]   # sockets: local (AF_UNIX) only
    buf = ctypes.create_string_buffer(b''.join(f))

    class Prog(ctypes.Structure):
        _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]
    prog = Prog(len(f), ctypes.cast(buf, ctypes.c_void_p))
    _must(libc.prctl(22, 2, ctypes.byref(prog), 0, 0))


def lock(work, seconds):
    """preexec_fn for the child. Any failure raises, so nothing runs unlocked."""
    def apply():
        resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
        resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
        resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        _must(libc.prctl(38, 1, 0, 0, 0))
        _landlock(work)
        _seccomp()
    return apply


def command(lang, work, code):
    name, filename, _, shell, _ = LANGS[lang]
    with open(os.path.join(work, filename), 'w', encoding='utf-8') as f:
        f.write(code)
    env = {'PATH': PATH, 'HOME': work, 'TMPDIR': work, 'LANG': 'C.UTF-8', 'GOCACHE': work + '/.gocache', 'GOPATH': work + '/.gopath'}
    return ['/bin/bash', '-c', shell], env


def clean_up(work):
    """Ends anything the program left running in the background."""
    mark = ('HOME=' + work).encode()
    for pid in os.listdir('/proc'):
        if pid.isdigit() and int(pid) != os.getpid():
            try:
                with open('/proc/%s/environ' % pid, 'rb') as f:
                    if mark in f.read().split(b'\0'):
                        os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass


_found = None


def available():
    global _found
    if _found is not None:
        return _found
    _found = {}
    for lang, (name, _, needs, _, hello) in LANGS.items():
        if not ARCH or not all(shutil.which(n, path=PATH) for n in needs):
            continue
        work = tempfile.mkdtemp(prefix='probe-')
        try:
            argv, env = command(lang, work, hello)
            r = subprocess.run(argv, cwd=work, env=env, capture_output=True, timeout=60, preexec_fn=lock(work, 60))
            if r.returncode == 0:
                _found[lang] = {'name': name}
            else:
                print('[sandbox] %s is off: %s' % (lang, r.stderr[-200:]), file=sys.stderr, flush=True)
        except Exception as e:
            print('[sandbox] %s is off: %s' % (lang, e), file=sys.stderr, flush=True)
        finally:
            clean_up(work)
            shutil.rmtree(work, ignore_errors=True)
    return _found
