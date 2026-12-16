import ctypes
import struct
import sys
import time

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
IOCTL_THINHV_TELEMETRY   = (0x22 << 16) | (0 << 14) | (0x800 << 2) | 0
IOCTL_THINHV_CR4_CHECK   = (0x22 << 16) | (0 << 14) | (0x801 << 2) | 0
IOCTL_THINHV_BRIDGE_TEST = (0x22 << 16) | (0 << 14) | (0x802 << 2) | 0
HV_AUTH_MAGIC = 0xCAFEBABE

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

def read_guest_cr4(k32):
    h = k32.CreateFileW("\\\\.\\ThinHypervisor", GENERIC_READ, 3, None, OPEN_EXISTING, 0, None)
    if h in (-1, 0, 0xFFFFFFFFFFFFFFFF):
        return None
    buf = ctypes.create_string_buffer(8)
    returned = ctypes.c_uint32(0)
    ok = k32.DeviceIoControl(h, IOCTL_THINHV_CR4_CHECK, None, 0, buf, 8, ctypes.byref(returned), None)
    k32.CloseHandle(h)
    if not ok or returned.value < 8:
        return None
    return struct.unpack("<Q", buf.raw[:8])[0]

def run_bridge_test(k32):
    h = k32.CreateFileW("\\\\.\\ThinHypervisor", GENERIC_READ, 3, None, OPEN_EXISTING, 0, None)
    if h in (-1, 0, 0xFFFFFFFFFFFFFFFF):
        return None
    buf = ctypes.create_string_buffer(32)
    returned = ctypes.c_uint32(0)
    ok = k32.DeviceIoControl(h, IOCTL_THINHV_BRIDGE_TEST, None, 0, buf, 32, ctypes.byref(returned), None)
    k32.CloseHandle(h)
    if not ok or returned.value < 32:
        return None
    vals = struct.unpack("<QQQII", buf.raw[:32])
    return {
        "expected": vals[0],
        "ring1_read": vals[1],
        "guest_cr3": vals[2],
        "calls": vals[3],
        "verified": vals[4],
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

    cpuid_code = (
        b"\x53"
        b"\x89\xC8"
        b"\x89\xD1"
        b"\x0F\xA2"
        b"\x41\x89\x00"
        b"\x41\x89\x58\x04"
        b"\x41\x89\x48\x08"
        b"\x41\x89\x50\x0C"
        b"\x5B\xC3"
    )
    mem = k32.VirtualAlloc(None, 4096, 0x3000, 0x40)
    ctypes.memmove(mem, cpuid_code, len(cpuid_code))
    cpuid_fn = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))(mem)

    tel0 = read_ioctl_telemetry(k32)
    cpu_count = tel0["total_cpus"] if tel0 else 1

    if tel0:
        cr4_val = read_guest_cr4(k32)
        unauth_buf = (ctypes.c_uint32 * 4)()
        cpuid_fn(0x13371337, 0, unauth_buf)
        unauth_sig = struct.pack("<III", unauth_buf[1], unauth_buf[2], unauth_buf[3])

        leaf1_buf = (ctypes.c_uint32 * 4)()
        cpuid_fn(1, 0, leaf1_buf)
        hv_bit = (leaf1_buf[2] >> 31) & 1
        vmxe_bit = ((cr4_val >> 13) & 1) if cr4_val is not None else 1

        print(
            f"[Stealth] HV_Bit={hv_bit} | CR4_VMXE={vmxe_bit} | "
            f"YetkisizCPUID={'Gizli' if unauth_sig != b'ThinHV-Ring1' else 'ACIK'} | AuthKey=0x{HV_AUTH_MAGIC:X}",
            flush=True
        )

        bridge = run_bridge_test(k32)
        if bridge:
            durum = "DOGRULANDI" if bridge["verified"] == 1 else "HATALI"
            print(
                f"[Bridge]  Ring1_MemRead={durum} (0x{bridge['ring1_read']:016X} == 0x{bridge['expected']:016X}) | "
                f"GuestCR3=0x{bridge['guest_cr3']:X} | BridgeCalls={bridge['calls']}",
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