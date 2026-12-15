import ctypes
import struct
import sys
import time

def raw_cpuid(fn, leaf):
    out_buf = (ctypes.c_uint32 * 4)()
    fn(None, leaf, out_buf)
    return out_buf[0], out_buf[1], out_buf[2], out_buf[3]

def query_hv(seconds=1):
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

    for i in range(seconds):
        eax, ebx, ecx, edx = raw_cpuid(fn, 0x13371337)
        sig = struct.pack("<III", ebx, ecx, edx)
        if sig == b"ThinHV-Ring1":
            u_reason, u_qual, vmr_err, vmr_rsn = raw_cpuid(fn, 0x13371338)
            status = "Temiz" if u_reason == 0xFFFFFFFF else f"Reason={u_reason} Qual=0x{u_qual:08X}"
            vmr = f" | VmResumeErr={vmr_err} (Reason={vmr_rsn})" if vmr_err != 0 else ""
            print(f"[{i+1}s] DOGRULANDI (Ring -1) | TotalExits={eax} | Unexpected={status}{vmr}", flush=True)
        else:
            print(f"[{i+1}s] Hipervizor imzasi bulunamadi.", flush=True)
        if i + 1 < seconds:
            time.sleep(1)

if __name__ == "__main__":
    sec = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    query_hv(sec)