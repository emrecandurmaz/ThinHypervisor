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
    buf = ctypes.create_string_buffer(88)
    returned = ctypes.c_uint32(0)
    ok = k32.DeviceIoControl(h, IOCTL_THINHV_TELEMETRY, None, 0, buf, 88, ctypes.byref(returned), None)
    k32.CloseHandle(h)
    if not ok or returned.value < 88:
        return None
    vals = struct.unpack("<qqQQQQIIQQII16s", buf.raw[:88])
    return {
        "exits": vals[0],
        "unexp_reason": vals[1],
        "unexp_qual": vals[2],
        "unexp_rip": vals[3],
        "unexp_cr0": vals[4],
        "unexp_cr4": vals[5],
        "unexp_cs": vals[6],
        "unexp_len": vals[7],
        "vmr_err": vals[8],
        "vmr_rsn": vals[9],
        "virt_cpus": vals[10],
        "total_cpus": vals[11],
        "bytes": vals[12].hex(" ")
    }

def query_hv(seconds=10):
    k32 = ctypes.windll.kernel32
    k32.SetThreadAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    k32.SetThreadAffinityMask.restype = ctypes.c_size_t
    k32.GetCurrentThread.restype = ctypes.c_void_p
    k32.SetThreadAffinityMask(k32.GetCurrentThread(), 1)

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

    for sec in range(seconds):
        out_buf = (ctypes.c_uint32 * 4)()
        fn(None, 0x13371337, out_buf)
        sig = struct.pack("<III", out_buf[1], out_buf[2], out_buf[3])
        tel = read_ioctl_telemetry(k32)

        if sig == b"ThinHV-Ring1":
            print(f"[{sec}s] CPU0 Ring -1 Aktif | TotalExits={out_buf[0]} | Status=Temiz", flush=True)
        elif tel is not None:
            print(
                f"[{sec}s] CPU0 Safe-Exit -> Reason={tel['unexp_reason']} | Qual=0x{tel['unexp_qual']:X} | "
                f"RIP=0x{tel['unexp_rip']:016X} | CS=0x{tel['unexp_cs']:X} | Len={tel['unexp_len']} | "
                f"VmrErr={tel['vmr_err']} | Bytes=[{tel['bytes']}]",
                flush=True
            )
            break
        else:
            print(f"[{sec}s] Hipervizor imzasi bulunamadi.", flush=True)
        time.sleep(1.0)

if __name__ == "__main__":
    sec = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    query_hv(sec)