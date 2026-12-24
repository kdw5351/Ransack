"""Compile the three built-in Mbed TLS known-answer fixtures with the project MSVC toolchain."""
from pathlib import Path
import hashlib
import json


VENDOR = Path(__file__).resolve().parent / 'vendor'
UNITS = {
    'MbedTLS_AES': ('aes', 'a1a56ccfb209f9a786d06c788d691a5e001af5bd529a9f73763b086f8e7d0fc7'),
    'MbedTLS_ChaCha20': ('chacha20', '3483b7b1d5453a230e1cb2e94ecdefb218f7d223404dc69d3afaf448fd3fdb5f'),
    'MbedTLS_DES': ('des', '226e84b82f446467375ef695228e83cbe647e14e8c6a92a1128370858c6b8ae6'),
}


def _check(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError('Unexpected fixture or library file: ' + path.name)


def build(name, src, work, tool):
    """Build one local fixture and return its executable path. Never run it."""
    if name not in UNITS:
        raise ValueError('Unknown Mbed TLS fixture')
    src, work = Path(src).resolve(), Path(work).resolve()
    module, vector_hash = UNITS[name]
    _check(src / 'vectors.h', vector_hash)
    for rel, digest in json.loads((VENDOR / 'origin.json').read_bytes())['files'].items():
        _check(VENDOR / rel, digest)
    options = [*tool.COMMON, '/I' + str(src), '/I' + str(VENDOR / 'config'),
               '/I' + str(VENDOR / 'library'),
               '/I' + str(VENDOR / 'include'), '/DMBEDTLS_' + module.upper() + '_C']
    objects = []
    for unit in (module, 'platform_util'):
        code = src / 'provider' if unit == module else VENDOR / 'library'
        obj = name + '_' + unit + '.obj'
        tool.execute(work, name + '_' + unit, [tool.CL, *options, '/TC', '/Fo' + obj,
                                               code / (unit + '.c')])
        objects.append(obj)
    driver = name + '.obj'
    tool.execute(work, name + '_driver', [tool.CL, *options, *tool.CXX, '/Fo' + driver,
                                         src / (name + '.cpp')])
    exe = name + '.exe'
    tool.execute(work, name + '_link', [tool.LINK, '/nologo', '/INCREMENTAL:NO', '/Brepro',
                                        '/OPT:REF', '/OPT:ICF', '/NODEFAULTLIB:oldnames.lib',
                                        '/MAP:' + name + '.map',
                                        '/OUT:' + exe, *tool.LIBS, driver, *objects, 'kernel32.lib'])
    return work / exe
