"""Build independent 32-bit, embedded-vector targets. No target is run here."""
from pathlib import Path


VENDOR = Path(__file__).resolve().parent / 'vendor'
PROVIDERS = {
    'Libavutil_TEA': VENDOR / 'ffmpeg' / 'tea.c',
    'PyCryptodome_Salsa20': VENDOR / 'pycryptodome' / 'fixture.c',
}


def build(name, src, work, tool):
    provider = PROVIDERS[name]
    src = Path(src).resolve()
    work = Path(work).resolve()
    tool.execute(work, 'provider', [
        tool.CL, *tool.COMMON, '/TC', '/I' + str(provider.parent),
        '/Foprovider.obj', src / 'provider' / provider.name,
    ])
    tool.execute(work, 'driver', [
        tool.CL, *tool.COMMON, *tool.CXX, '/I' + str(src),
        '/I' + str(provider.parent), '/Fodriver.obj', src / (name + '.cpp'),
    ])
    tool.execute(work, 'link', [
        tool.LINK, '/nologo', '/incremental:no', '/brepro', '/opt:ref',
        '/opt:icf', '/nodefaultlib:oldnames.lib', '/map:' + name + '.map',
        '/out:' + name + '.exe', *tool.LIBS, 'driver.obj', 'provider.obj',
        'kernel32.lib',
    ])
    return work / (name + '.exe')
