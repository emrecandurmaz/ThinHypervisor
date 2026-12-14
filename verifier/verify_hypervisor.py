import ctypes
import struct

def query_hv_cpuid(leaf=0x13371337):
    k32 = ctypes.windll.kernel32
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]

    # x64 shellcode:
    # push rbx
    # mov eax, edx
    # xor ecx, ecx
    # cpuid
    # mov [r8], eax
    # mov [r8+4], ebx
    # mov [r8+8], ecx
    # mov [r8+12], edx
    # pop rbx
    # ret
    code = (
        b"\x53"
        b"\x89\xD0"
        b"\x31\xC9"
        b"\x0F\xA2"
        b"\x41\x89\x00"
        b"\x41\x89\x58\x04"
        b"\x41\x89\x48\x08"
        b"\x41\x89\x50\x0C"
        b"\x5B"
        b"\xC3"
    )

    mem = k32.VirtualAlloc(None, len(code), 0x3000, 0x40)
    ctypes.memmove(mem, code, len(code))

    out_buf = (ctypes.c_uint32 * 4)()
    fn_type = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
    fn = fn_type(mem)
    fn(None, leaf, out_buf)

    sig = struct.pack("<III", out_buf[1], out_buf[2], out_buf[3])
    print(f"EAX=0x{out_buf[0]:08X} | Raw EBX:ECX:EDX = {sig}")
    if sig == b"ThinHV-Ring1":
        print("[+] DOGRULANDI: Sistem su an ThinHypervisor (Ring -1) altinda calisiyor!")
    else:
        print("[-] Hipervizor imzasi bulunamadi (Ring -1 aktif degil).")

if __name__ == "__main__":
    query_hv_cpuid()