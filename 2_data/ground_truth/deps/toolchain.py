"""MSVC x86 tools from a Visual Studio developer prompt or GT_* overrides."""
from pathlib import Path
import os
import subprocess

VC = Path(os.getenv("GT_VC") or os.getenv("VCToolsInstallDir") or "missing-vc").resolve()
BIN = Path(os.getenv("GT_MSVC_BIN") or VC / "bin/Hostx64/x86").resolve()
SDK = Path(os.getenv("GT_SDK") or os.getenv("WindowsSdkDir") or "missing-sdk").resolve()
SDKVER = (os.getenv("GT_SDK_VERSION") or os.getenv("WindowsSDKVersion")
          or "10.0.26100.0").strip("/\\")
INC = SDK / 'Include' / SDKVER
LIBROOT = SDK if (SDK/'um/x86').is_dir() else SDK/'Lib'/SDKVER
LINK = BIN / 'link.exe'
CL = BIN / 'cl.exe'
BASE_FLAGS = ['/nologo', '/c', '/MT', '/O2', '/Gy', '/Gw',
              '/DNDEBUG', '/utf-8', '/W3',
              *['/I'+str(d) for d in [VC/'include', INC/'ucrt', INC/'shared', INC/'um', INC/'winrt']]]
COMMON = BASE_FLAGS.copy()
CXX = ['/std:c++17', '/EHsc', '/Zc:__cplusplus']
CPPOPT = ['/DCRYPTOPP_DISABLE_ASM', '/D_SILENCE_STDEXT_ARR_ITERS_DEPRECATION_WARNING']
TINYOPT = ['/DAES256=1', '/DCBC=1', '/DECB=0', '/DCTR=0']
LIBS = ['/libpath:'+str(d) for d in [VC/'lib/x86', LIBROOT/'um/x86', LIBROOT/'ucrt/x86']]


def configure(condition):
    if not all(p.is_file() for p in (CL, LINK, BIN / "lib.exe")) or not (VC / "include").is_dir():
        raise RuntimeError("Use a Visual Studio developer prompt or set GT_VC and GT_MSVC_BIN.")
    if not all(p.is_dir() for p in (INC / "um", INC / "ucrt", LIBROOT / "um/x86", LIBROOT / "ucrt/x86")):
        raise RuntimeError("Windows SDK missing. Check GT_SDK and GT_SDK_VERSION.")
    COMMON[:] = BASE_FLAGS
    options = {"noinline": "/Ob0", "round": "/DFS_LEVEL=1", "parts": "/DFS_LEVEL=2"}
    if condition in options:
        COMMON.insert(COMMON.index("/O2") + 1, options[condition])
    for flag in ("CL", "_CL_", "LINK", "_LINK_"):
        os.environ.pop(flag, None)


def execute(where, name, cmd):
    if cmd[0] == LINK and not any(str(arg).lower().startswith("/map:") for arg in cmd):
        output = next(str(arg)[5:] for arg in cmd if str(arg).lower().startswith("/out:"))
        cmd = [*cmd, "/map:" + Path(output).stem + ".map"]
    where.mkdir(exist_ok=True, parents=True)
    log = where / (name + '.log')
    p = subprocess.run(cmd, cwd=where, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log.write_bytes(subprocess.list2cmdline(list(map(str, cmd))).encode() + b'\n' + p.stdout)
    if p.returncode:
        raise RuntimeError(f'{log}\n{p.stdout[-1500:].decode(errors="replace")}')
