"""Build one fixed-input fixture from the matching GNU Nettle C sources."""
from pathlib import Path

VENDOR = Path(__file__).resolve().parent / "vendor"
MODULES = {
    "Nettle_ChaCha20": ("chacha-set-key", "chacha-set-nonce",
                        "chacha-core-internal", "chacha-crypt", "memxor3"),
    "Nettle_Salsa20": ("salsa20-256-set-key", "salsa20-set-nonce",
                       "salsa20-core-internal", "salsa20-crypt-internal",
                       "salsa20-crypt", "memxor3"),
    "Nettle_DES": ("des", "cbc", "memxor", "memxor3"),
}


def build(name, src, work, tool):
    """Compile the portable C implementation and link the x86 C++ driver."""
    modules = MODULES[name]
    src, work = Path(src).resolve(), Path(work).resolve()
    objects = work / (name + "-objects")
    include = ["/I" + str(src), "/I" + str(src / "common"), "/I" + str(VENDOR)]
    flags = [tool.CL, *tool.COMMON, *include]
    for mod in modules:
        tool.execute(objects, mod, [
            *flags, "/TC", "/std:c11", "/Fo" + mod + ".obj", src / "provider" / (mod + ".c")
        ])
    tool.execute(objects, "driver", [
        *flags, *tool.CXX, "/Fodriver.obj", src / (name + ".cpp")
    ])
    exe = work / (name + ".exe")
    tool.execute(work, name, [
        tool.LINK, "/nologo", "/incremental:no", "/brepro", "/opt:ref", "/opt:icf",
        "/nodefaultlib:oldnames.lib", "/out:" + exe.name, *tool.LIBS,
        objects / "driver.obj", *(objects / (mod + ".obj") for mod in modules),
        "kernel32.lib",
    ])
    return exe
