import ctypes
import struct
import sys
import time

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
IOCTL_THINHV_TELEMETRY = (0x22 << 16) | (0 << 14) | (0x800 << 2) | 0

def read_ioctl_telemetry(k32):
    h = k32.CreateFileW("\\\\.\\ThinHypervisor", GENERIC_READ, 3, None, OPEN_EXISTING, 0, None)
    if h in (-1, 0, 0xFFFFFFFFFFFFFFFF):
        return None
    buf = ctypes.create_string_buffer(104)
    returned = ctypes.c_uint32(0)
    ok = k32.DeviceIoControl(h, IOCTL_THINHV_TELEMETRY, None, 0, buf, 104, ctypes.byref(returned), None)
    k32.CloseHandle(h)
    if not ok or returned.value < 104:
        return None
    vals = struct.unpack("<qQQQQqQQIIQII16s", buf.raw[:104])
    return {
        "asm_exits": vals[0],
        "asm_reason": vals[1] & 0xFFFF,
        "asm_qual": vals[2],
        "asm_rip": vals[3],
        "asm_stage": vals[4],
        "unexp_reason": vals[5],
        "unexp_qual": vals[6],
        "unexp_rip": vals[7],
        "unexp_cs": vals[8],
        "unexp_len": vals[9],
        "vmr_err": vals[10],
        "virt_cpus": vals[11],
        "total_cpus": vals[12],
        "bytes": vals[13].hex(" ")
    }

def query_hv(seconds=10):
    k32 = ctypes.windll.kernel32
    k32.SetThreadAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    k32.SetThreadAffinityMask.restype = ctypes.c_size_t
    k32.GetCurrentThread.restype = ctypes.c_void_p
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.DeviceIoControl.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]

    code = (
        b"\x53\x89\xD0\x31\xC9\x0F\xA2"
        b"\x41\x89\x00\x41\x89\x58\x04\x41\x89\x48\x08\x41\x89\x50\x0C"
        b"\x5B\xC3"
    )
    mem = k32.VirtualAlloc(None, len(code), 0x3000, 0x40)
    ctypes.memmove(mem, code, len(code))
    fn_type = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
    fn = fn_type(mem)

    # Pin to CPU 0 once to verify Ring -1 signature, then move to native CPU 1!
    k32.SetThreadAffinityMask(k32.GetCurrentThread(), 1)
    out_buf = (ctypes.c_uint32 * 4)()
    fn(None, 0x13371337, out_buf)
    sig = struct.pack("<III", out_buf[1], out_buf[2], out_buf[3])

    k32.SetThreadAffinityMask(k32.GetCurrentThread(), 2)
    print(f"[0.0s] CPU0 Imza={sig.decode(errors='ignore')} | Izleme CPU 1 uzerinden baslatildi.", flush=True)

    ticks = int(seconds * 50) # 20ms interval
    last_printed = ""
    for i in range(ticks):
        tel = read_ioctl_telemetry(k32)
        if tel is None:
            print(f"[{i*0.02:.2f}s] Hipervizor aygiti kapali.", flush=True)
            break

        line = (
            f"[{i*0.02:.2f}s] Stage={tel['asm_stage']} | AsmExits={tel['asm_exits']} | "
            f"LastReason={tel['asm_reason']} | Unexp={tel['unexp_reason']} | "
            f"RIP=0x{tel['asm_rip']:016X} | VirtCpus={tel['virt_cpus']}"
        )
        is_event = (tel["asm_reason"] != 10) or (tel["unexp_reason"] != -1) or (tel["virt_cpus"] == 0)
        if is_event and line != last_printed:
            last_printed = line
            print(f"[!] OLAY -> {line} | Qual=0x{tel['asm_qual']:X} | Bytes=[{tel['bytes']}]", flush=True)
        elif i % 50 == 0:
            print(line, flush=True)

        time.sleep(0.02)

if __name__ == "__main__":
    sec = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    query_hv(sec)