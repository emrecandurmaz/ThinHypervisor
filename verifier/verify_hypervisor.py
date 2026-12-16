import ctypes
import statistics
import struct
import sys
import time

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
IOCTL_THINHV_TELEMETRY = (0x22 << 16) | (0 << 14) | (0x800 << 2) | 0
IOCTL_THINHV_SELF_READ_TEST = (0x22 << 16) | (0 << 14) | (0x801 << 2) | 0
HV_AUTH_MAGIC = 0xCAFEBABE

def read_ioctl_telemetry(k32):
    h = k32.CreateFileW("\\\\.\\ThinHypervisor", GENERIC_READ, 3, None, OPEN_EXISTING, 0, None)
    if h in (-1, 0, 0xFFFFFFFFFFFFFFFF):
        return None
    buf = ctypes.create_string_buffer(80)
    returned = ctypes.c_uint32(0)
    ok = k32.DeviceIoControl(h, IOCTL_THINHV_TELEMETRY, None, 0, buf, 80, ctypes.byref(returned), None)
    k32.CloseHandle(h)
    if not ok or returned.value < 80:
        return None
    vals = struct.unpack("<qqqQQQIIIIIIII", buf.raw[:80])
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
        "cloaked_pages": vals[10],
        "cloak_blocks": vals[11],
        "tsc_comp": vals[12],
        "stealth_flags": vals[13],
    }

def run_self_read_test(k32):
    h = k32.CreateFileW("\\\\.\\ThinHypervisor", GENERIC_READ, 3, None, OPEN_EXISTING, 0, None)
    if h in (-1, 0, 0xFFFFFFFFFFFFFFFF):
        return None
    buf = ctypes.create_string_buffer(8)
    returned = ctypes.c_uint32(0)
    ok = k32.DeviceIoControl(h, IOCTL_THINHV_SELF_READ_TEST, None, 0, buf, 8, ctypes.byref(returned), None)
    k32.CloseHandle(h)
    if not ok or returned.value < 8:
        return None
    return struct.unpack("<Q", buf.raw[:8])[0]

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

    # void cpuid_fn(uint32_t leaf, uint32_t subleaf, uint32_t* out4)
    # RCX=leaf, RDX=subleaf, R8=out4
    cpuid_code = (
        b"\x53"                      # push rbx
        b"\x89\xC8"                  # mov eax, ecx
        b"\x89\xD1"                  # mov ecx, edx
        b"\x0F\xA2"                  # cpuid
        b"\x41\x89\x00"              # mov [r8], eax
        b"\x41\x89\x58\x04"          # mov [r8+4], ebx
        b"\x41\x89\x48\x08"          # mov [r8+8], ecx
        b"\x41\x89\x50\x0C"          # mov [r8+12], edx
        b"\x5B\xC3"                  # pop rbx; ret
    )
    # uint64_t rdtsc_cpuid_delta(void)
    tsc_code = (
        b"\x53"                      # push rbx
        b"\x0F\x31"                  # rdtsc
        b"\x48\xC1\xE2\x20"          # shl rdx, 32
        b"\x48\x09\xD0"              # or rax, rdx
        b"\x49\x89\xC1"              # mov r9, rax
        b"\x31\xC0"                  # xor eax, eax
        b"\x31\xC9"                  # xor ecx, ecx
        b"\x0F\xA2"                  # cpuid
        b"\x0F\x31"                  # rdtsc
        b"\x48\xC1\xE2\x20"          # shl rdx, 32
        b"\x48\x09\xD0"              # or rax, rdx
        b"\x4C\x29\xC8"              # sub rax, r9
        b"\x5B\xC3"                  # pop rbx; ret
    )

    mem = k32.VirtualAlloc(None, 4096, 0x3000, 0x40)
    ctypes.memmove(mem, cpuid_code, len(cpuid_code))
    ctypes.memmove(mem + 64, tsc_code, len(tsc_code))

    cpuid_fn = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))(mem)
    tsc_fn = ctypes.CFUNCTYPE(ctypes.c_uint64)(mem + 64)

    tel0 = read_ioctl_telemetry(k32)
    cpu_count = tel0["total_cpus"] if tel0 else 1

    if tel0:
        cloaked_read = run_self_read_test(k32)
        samples = [tsc_fn() for _ in range(100)]
        med_cycles = int(statistics.median(samples))

        unauth_buf = (ctypes.c_uint32 * 4)()
        cpuid_fn(0x13371337, 0, unauth_buf)
        unauth_sig = struct.pack("<III", unauth_buf[1], unauth_buf[2], unauth_buf[3])

        leaf1_buf = (ctypes.c_uint32 * 4)()
        cpuid_fn(1, 0, leaf1_buf)
        hv_bit = (leaf1_buf[2] >> 31) & 1

        tel_after = read_ioctl_telemetry(k32)
        print(
            f"[Stealth] HV_Bit={hv_bit} | YetkisizCPUID={'Gizli' if unauth_sig != b'ThinHV-Ring1' else 'ACIK'} | "
            f"CPUID_Cycles={med_cycles} | EPT_Cloak(.text)={tel_after['cloaked_pages']}p "
            f"(Okunan=0x{cloaked_read:016X}, Engellenen={tel_after['cloak_blocks']})",
            flush=True
        )

    for sec in range(seconds):
        active_cores = 0
        total_exits = 0
        ept_tag = ""
        eptp_val = 0

        for cpu in range(cpu_count):
            k32.SetThreadAffinityMask(k32.GetCurrentThread(), 1 << cpu)
            out_buf = (ctypes.c_uint32 * 4)()
            cpuid_fn(0x13371337, HV_AUTH_MAGIC, out_buf)
            sig = struct.pack("<III", out_buf[1], out_buf[2], out_buf[3])
            if sig == b"ThinHV-Ring1":
                active_cores += 1
                total_exits = out_buf[0]
                ept_buf = (ctypes.c_uint32 * 4)()
                cpuid_fn(0x13371338, HV_AUTH_MAGIC, ept_buf)
                ept_tag = struct.pack("<I", ept_buf[3]).decode(errors="ignore")
                eptp_val = (ept_buf[2] << 32) | ept_buf[1]

        tel = read_ioctl_telemetry(k32)
        if active_cores > 0:
            v_cpus = tel["virt_cpus"] if tel else active_cores
            ept_viol = tel["ept_violations"] if tel else 0
            unexp = tel["unexp_reason"] if tel else -1
            status = "Temiz" if (unexp == -1 and v_cpus == cpu_count) else f"Unexp={unexp}"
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