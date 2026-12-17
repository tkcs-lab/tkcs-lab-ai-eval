"""Offline, rootless scratch image assembly. No daemon or package installation."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

LIB = 'usr/lib/x86_64-linux-gnu/'
PY = 'usr/lib/python3.13/'
MODULES = set("""
abc _collections_abc _colorize _py_abc _sitebuiltins ast codecs collections contextlib copy
copyreg ctypes dataclasses difflib dis encodings enum fnmatch functools genericpath glob
heapq importlib io ipaddress json keyword linecache ntpath opcode _opcode_metadata operator
os pathlib platform posixpath re reprlib selectors signal socket stat string struct
textwrap token tokenize traceback types typing warnings weakref _weakrefset zipimport
""".split())
LIBRARIES = 'libc.so.6 libm.so.6 libz.so.1 libexpat.so.1 libffi.so.8 libseccomp.so.2'.split()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.GNU_FORMAT) as tar:
        for name, data in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755 if name.startswith(('lib64/', 'usr/bin/')) else 0o644
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return out.getvalue()


def layer(cache, root):
    for line in Path(__file__).with_name('packages.sha256').read_text().splitlines():
        expected, path = line.split()
        deb = cache / Path(path).name
        data = deb.read_bytes()
        if digest(data) != expected:
            raise ValueError(f'package mismatch: {deb.name}')
        subprocess.run(['/usr/bin/dpkg-deb', '-x', '-', root], input=data, check=True)
    names = {LIB + lib: LIB + lib for lib in LIBRARIES}
    names['lib64/ld-linux-x86-64.so.2'] = LIB + 'ld-linux-x86-64.so.2'
    names['usr/bin/python3.13'] = 'usr/bin/python3.13'
    for path in (root / PY).rglob('*.py'):
        part = path.relative_to(root / PY).parts[0].removesuffix('.py')
        if part in MODULES:
            name = path.relative_to(root).as_posix()
            names[name] = name
    for module in ('_ctypes', 'resource'):
        name = PY + f'lib-dynload/{module}.cpython-313-x86_64-linux-gnu.so'
        names[name] = name
    files = {}
    for dest, src in names.items():
        path = (root / src).resolve(strict=True)
        if not path.is_relative_to(root):
            raise ValueError('external dependency')
        files[dest] = path.read_bytes()
    return archive(files)


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def build(cache):
    with tempfile.TemporaryDirectory() as tmp:
        data = layer(cache, Path(tmp).resolve())
    diff = 'sha256:' + digest(data)
    config = encode(dict(os='linux', architecture='amd64',
                         config=dict(User='10001:10001', Env=['PATH=/usr/bin'],
                                     Entrypoint=['/usr/bin/python3.13']),
                         rootfs=dict(type='layers', diff_ids=[diff]),
                         history=[dict(created_by='M1.5 scratch')]))
    name = digest(config) + '.json'
    manifest = encode([dict(Config=name, RepoTags=[], Layers=['layer.tar'])])
    return archive({name: config, 'manifest.json': manifest, 'layer.tar': data}), digest(config), diff


if __name__ == '__main__':
    _, cache, output = sys.argv
    image, identifier, diff = build(Path(cache))
    with open(output, 'xb') as stream:
        stream.write(image)
    print('configuration sha256:' + identifier, 'layer', diff, 'archive', digest(image))
