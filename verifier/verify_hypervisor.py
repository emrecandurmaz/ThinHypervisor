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
    buf = ctypes.create_string_buffer(64)
    returned = ctypes.c_uint32(0)
    ok = k32.DeviceIoControl(h, IOCTL_THINHV_TELEMETRY, None, 0, buf, 64, ctypes.byref(returned), None)
    k32.CloseHandle(h)
    if not ok or returned.value < 64:
        return None
    vals = struct.unpack("<qqqQQQIIII", buf.raw[:64])
    return {
        "exits": vals[0],
        "ept_violations": vals[1],
        "unexp_reason": vals[2],
        "unexp_qual": vals[3],
        "unexp_rip": vals[4],
        "eptp": vals[5],
        "ept_active": vals[6],
        "virt_cpus": vals[7],
        "total_cpus": vals[8],
        "vmr_err": vals[9],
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

    tel0 = read_ioctl_telemetry(k32)
    cpu_count = tel0["total_cpus"] if tel0 else 1

    for sec in range(seconds):
        active_cores = 0
        total_exits = 0
        ept_tag = ""
        eptp_val = 0

        for cpu in range(cpu_count):
            k32.SetThreadAffinityMask(k32.GetCurrentThread(), 1 << cpu)
            out_buf = (ctypes.c_uint32 * 4)()
            fn(None, 0x13371337, out_buf)
            sig = struct.pack("<III", out_buf[1], out_buf[2], out_buf[3])
            if sig == b"ThinHV-Ring1":
                active_cores += 1
                total_exits = out_buf[0]
                ept_buf = (ctypes.c_uint32 * 4)()
                fn(None, 0x13371338, ept_buf)
                ept_tag = struct.pack("<I", ept_buf[3]).decode(errors="ignore")
                eptp_val = (ept_buf[2] << 32) | ept_buf[1]

        tel = read_ioctl_telemetry(k32)
        if active_cores > 0:
            v_cpus = tel["virt_cpus"] if tel else active_cores
            ept_viol = tel["ept_violations"] if tel else 0
            unexp = tel["unexp_reason"] if tel else -1
            if unexp == -1 and v_cpus == cpu_count:
                status = "Temiz"
            else:
                qual = tel["unexp_qual"] if tel else 0
                status = f"Unexp={unexp} (Qual=0x{qual:X})"
            print(
                f"[{sec}s] Cekirdekler={v_cpus}/{cpu_count} | {ept_tag} (EPTP=0x{eptp_val:016X}) | "
                f"TotalExits={total_exits} | EptViol={ept_viol} | Status={status}",
                flush=True
            )
        else:
            print(f"[{sec}s] Hipervizor imzasi bulunamadi.", flush=True)
        time.sleep(1.0)

if __name__ == "__main__":
    sec = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    query_hv(sec)