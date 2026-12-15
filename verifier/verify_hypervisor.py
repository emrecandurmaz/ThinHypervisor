import ctypes
import struct

def raw_cpuid(fn, leaf):
    out_buf = (ctypes.c_uint32 * 4)()
    fn(None, leaf, out_buf)
    return out_buf[0], out_buf[1], out_buf[2], out_buf[3]

def query_hv():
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

    eax, ebx, ecx, edx = raw_cpuid(fn, 0x13371337)
    sig = struct.pack("<III", ebx, ecx, edx)
    print(f"TotalExits={eax} | Signature={sig}")

    if sig == b"ThinHV-Ring1":
        print("[+] DOGRULANDI: Sistem su an ThinHypervisor (Ring -1) altinda calisiyor!")
        u_reason, u_qual, rip_lo, rip_hi = raw_cpuid(fn, 0x13371338)
        u_rip = (rip_hi << 32) | rip_lo
        if u_reason == 0xFFFFFFFF:
            print("[+] Beklenmeyen VM-Exit: YOK (Temiz)")
        else:
            print(f"[!] Ilk Beklenmeyen VM-Exit -> Reason={u_reason} | Qual=0x{u_qual:08X} | RIP=0x{u_rip:016X}")
    else:
        print("[-] Hipervizor imzasi bulunamadi (Ring -1 aktif degil).")

if __name__ == "__main__":
    query_hv()