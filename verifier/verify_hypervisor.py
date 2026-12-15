import ctypes
import struct
import sys
import time

def raw_cpuid(fn, leaf):
    out_buf = (ctypes.c_uint32 * 4)()
    fn(None, leaf, out_buf)
    return out_buf[0], out_buf[1], out_buf[2], out_buf[3]

def query_hv(seconds=6):
    k32 = ctypes.windll.kernel32
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]

    code = (
        b"\x53\x89\xD0\x31\xC9\x0F\xA2"
        b"\x41\x89\x00\x41\x89\x58\x04\x41\x89\x48\x08\x41\x89\x50\x0C"
        b"\x5B\xC3"
    )
    mem = k32.VirtualAlloc(None, len(code), 0x3000, 0x40)
    ctypes.memmove(mem, code, len(code))
    fn_type = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
    fn = fn_type(mem)

    ticks = int(seconds * 5)
    last_unexp = None
    for i in range(ticks):
        eax, ebx, ecx, edx = raw_cpuid(fn, 0x13371337)
        sig = struct.pack("<III", ebx, ecx, edx)
        if sig == b"ThinHV-Ring1":
            u_reason, u_qual, vmr_err, vmr_rsn = raw_cpuid(fn, 0x13371338)
            if u_reason != 0xFFFFFFFF and last_unexp != u_reason:
                last_unexp = u_reason
                print(f"[{i*0.2:.1f}s] YAKALANDI -> UnexpectedReason={u_reason} | Qual=0x{u_qual:08X} | VmResumeErr={vmr_err}", flush=True)
            elif i % 5 == 0:
                status = "Temiz" if u_reason == 0xFFFFFFFF else f"Reason={u_reason}"
                print(f"[{i*0.2:.1f}s] Ring -1 Aktif | TotalExits={eax} | Status={status}", flush=True)
        else:
            if i % 5 == 0:
                print(f"[{i*0.2:.1f}s] Hipervizor imzasi bulunamadi.", flush=True)
        time.sleep(0.2)

if __name__ == "__main__":
    sec = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    query_hv(sec)