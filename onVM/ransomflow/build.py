"""Build the two Windows Pin 3.31 tools with LLVM and the Windows SDK."""

import argparse
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent
TARGETS = {
    32: ("x86", "ia32", "IA32", "x86", "ransomflow"),
    64: ("x64", "intel64", "IA32E", "x86_64", "ransomflow_x64"),
}


def tool(name, folder):
    path = folder / name if folder else shutil.which(name)
    if not path or not Path(path).is_file():
        raise FileNotFoundError(f"Missing {name}. Set --llvm-bin or add LLVM to PATH.")
    return Path(path).resolve()


def include_flags(pin, target, crt_arch):
    includes = [
        "source/include/pin", "source/include/pin/gen", "extras/cxx/include", "extras",
        "extras/crt/include", "extras/crt", f"extras/crt/include/arch-{crt_arch}",
        "extras/crt/include/kernel/uapi", "extras/crt/include/kernel/uapi/asm-x86",
        "extras/components/include", f"extras/xed-{target}/include/xed",
        "source/tools/Utils", "source/tools/InstLib",
    ]
    return [f"/I{pin / rel}" for rel in includes]


def build(args, bits):
    arch, target, cpu, crt_arch, name = TARGETS[bits]
    pin = args.pin_root.resolve()
    runtime = pin / target
    crt = runtime / "runtime/pincrt"
    xed = pin / "extras" / f"xed-{target}"
    sdk = args.sdk_um.resolve() / arch / "kernel32.lib"
    for path in (pin / "source/include/pin/pin.H", crt / "pincrt.lib", sdk):
        if not path.is_file():
            raise FileNotFoundError(path)

    out = ROOT / "Build"
    out.mkdir(exist_ok=True)
    obj = out / f"{name}.obj"
    dll = out / f"{name}.dll"
    compiler = tool("clang-cl.exe", args.llvm_bin)
    linker = tool("lld-link.exe", args.llvm_bin)
    resources = [f"-resource-dir={args.resource_dir.resolve()}"] if args.resource_dir else []
    compile_cmd = [
        compiler, "/nologo", "/c", "/MD", "/O2", "/Gy", "/Oi-", "/GR-", "/GS-",
        "/EHs-", "/EHa-", "/Zc:threadSafeInit-", "/Zc:sizedDealloc-", f"-m{bits}",
        "/D__i386__" if bits == 32 else "/D__LP64__=1",
        "/DTARGET_WINDOWS", "/DPIN_CRT=1", f"/DTARGET_{cpu}", f"/DHOST_{cpu}",
        "/D_LIBCPP_DISABLE_AVAILABILITY", "/D_LIBCPP_NO_VCRUNTIME", "/D__BIONIC__",
        "-Wno-non-c-typedef-for-linkage", "-Wno-microsoft-include", "-Wno-unicode",
        f"/clang:-ffile-prefix-map={pin}=pin",
        "/FIinclude/msvc_compat.h", *include_flags(pin, target, crt_arch),
        f"/I{out}", *resources, f"/Fo{obj}", "ransomflow.cpp",
    ]
    subprocess.run(compile_cmd, cwd=ROOT, check=True)

    entry = "Ptrace_DllMainCRTStartup" + ("@12" if bits == 32 else "")
    link_cmd = [
        linker, "/DLL", "/NOLOGO", "/EXPORT:main", "/NODEFAULTLIB", "/INCREMENTAL:NO",
        "/OPT:REF", "/DYNAMICBASE", "/NXCOMPAT", "/IGNORE:4210", "/IGNORE:4049",
        f"/MACHINE:{arch}", f"/ENTRY:{entry}",
        *(["/safeseh:no"] if bits == 32 else []), f"/OUT:{dll}", "/timestamp:0",
        obj, crt / "crtbeginS.obj", runtime / "lib/pin.lib", xed / "lib/xed.lib",
        runtime / "lib/pinipc.lib", crt / "pincrt.lib", runtime / "lib/c++.lib", sdk,
    ]
    subprocess.run(link_cmd, check=True)
    print(f"Built {dll}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin-root", type=Path, default=ROOT.parents[1] / "pin",
                        help="Pin 3.31 Windows (clang) kit, defaults to pin/ in this repository")
    parser.add_argument("--sdk-um", type=Path, required=True,
                        help="Windows SDK Lib/<version>/um directory containing x86 and x64")
    parser.add_argument("--llvm-bin", type=Path, help="Directory with clang-cl.exe and lld-link.exe")
    parser.add_argument("--resource-dir", type=Path, help="Clang resource directory for split LLVM installs")
    options = parser.parse_args()
    for architecture in TARGETS:
        build(options, architecture)
