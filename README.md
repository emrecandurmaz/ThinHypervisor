# ThinHypervisor

A lightweight, educational x64 Windows kernel-mode **Intel VT-x (VMX)** hypervisor driver (`Ring -1`) built with **C++17**, **MASM64**, the **Windows Driver Kit (WDK)**, and a **Python** multi-core telemetry & stealth verifier.

`ThinHypervisor` virtualizes all active logical processors on the fly without requiring a reboot, isolates guest physical memory through a **4-level MTRR-aware Extended Page Table (EPT)**, masks hypervisor presence indicators from the guest OS, and exposes an authenticated `VMCALL` bridge for Ring -1 memory and hardware state inspection.

---

## Architecture Overview

```text
+-----------------------------------------------------------------------+
|  User Mode (Ring 3)                                                   |
|  └── verifier/verify_hypervisor.py                                    |
|       ├── Unauthenticated CPUID Probe (Stealth Check)                 |
|       ├── Authenticated CPUID Leaves (0x13371337 / 0x13371338)        |
|       └── DeviceIoControl (\\.\ThinHypervisor)                        |
+-----------------------------------+-----------------------------------+
                                    |
+-----------------------------------v-----------------------------------+
|  Windows Kernel (Ring 0 / VMX Non-Root)                               |
|  └── driver/driver.cpp (WDM Driver & IOCTL Dispatcher)                |
|       ├── Per-Core Affinity Launcher & Clean Unloader                 |
|       └── Authenticated VMCALL Invoker (ECX = 0xCAFEBABE)             |
+-----------------------------------+-----------------------------------+
                                    |  VM-Exit / VMRESUME
+-----------------------------------v-----------------------------------+
|  Hypervisor Layer (Ring -1 / VMX Root)                                |
|  └── driver/vmx_asm.asm + VmExitDispatch                              |
|       ├── 4-Level Identity EPT (4TPE) + Dynamic >512GB MMIO Mapping   |
|       ├── CPUID(1).ECX[31] Masking & CR4.VMXE Read Shadowing          |
|       └── Authenticated VMCALL Bridge (Read QWORD / Read GUEST_CR3)   |
+-----------------------------------------------------------------------+
```

---

## Key Capabilities

### Phase 1 — Per-Core Live Virtualization & Clean Devirtualization
* Transitions every logical CPU core into VMX non-root execution (`VMXON` -> `VMCLEAR` -> `VMPTRLD` -> `VMLAUNCH`) while preserving full segment descriptors, MSRs, stack pointers, and `CR0`/`CR3`/`CR4` states.
* Supports live unloading (`sc stop ThinHypervisor` / `deploy.ps1 -Action Uninstall`) by issuing an authenticated `VMCALL` on each core to execute `VMXOFF` and restore native execution cleanly.

### Phase 2 — MTRR-Aware 4-Level Identity EPT (`4TPE`)
* Constructs a 512 GB identity-mapped EPT hierarchy (`PML4` -> `PDPT` -> 2 MB `PD` large pages) with a 4 KB page table split for the low 2 MB physical range (`0x000000`–`0x1FFFFF`).
* Parses fixed and variable **MTRR** registers (`MSR_IA32_MTRR_*`) to assign accurate hardware cache types (`UC`, `WC`, `WT`, `WP`, `WB`) to every physical page.
* Dynamically maps high physical MMIO / PCIe BAR addresses (`>512 GB`) on demand during EPT violations (`Exit Reason 48`) and invalidates stale translations via `INVEPT`.

### Phase 3 — Hardware Stealth & Shadowing
* **Hypervisor Bit Masking:** Intercepts `CPUID` leaf `0x1` and clears `ECX[31]` so the guest OS sees bare-metal CPU feature flags.
* **Control Register Shadowing:** Uses `CR4_GUEST_HOST_MASK` and `CR4_READ_SHADOW` so `CR4.VMXE` (bit 13) reads as `0` inside the guest while remaining active in hardware.
* **Authenticated Hypervisor Leaves:** Custom telemetry leaves (`0x13371337` and `0x13371338`) only respond when `ECX == 0xCAFEBABE`; unauthenticated queries pass through to native `CPUID`, and unauthorized `VMCALL` instructions inject `#UD`.

### Phase 4 — Authenticated Ring -1 VMCALL Bridge
| VMCALL Code (`RAX`) | Auth Key (`ECX`) | Argument (`RDX`) | Description |
| :--- | :--- | :--- | :--- |
| `0x13371338` | `0xCAFEBABE` | — | Safely devirtualizes the current core (`VMXOFF`) and restores guest registers. |
| `0x1337133A` | `0xCAFEBABE` | Kernel VA | Reads a 64-bit `QWORD` from VMX root (`Ring -1`) and returns it in `RAX`. |
| `0x1337133B` | `0xCAFEBABE` | — | Reads the active guest `CR3` page-table base directly from the VMCS. |

---

## Repository Structure

```text
ThinHypervisor/
├── .github/workflows/       # Automated WDK build & test-signing CI pipeline
├── driver/
│   ├── hypervisor.h         # VMCS field encodings, MSR constants, EPT & VCPU structs
│   ├── driver.cpp           # EPT builder, MTRR resolver, VMCS setup, VM-Exit handler
│   └── vmx_asm.asm          # MASM64 VMLAUNCH, VMRESUME, VMXOFF, and INVEPT routines
├── verifier/
│   └── verify_hypervisor.py # Multi-core affinity verifier for stealth, EPT, and VMCALL bridge
└── deploy.ps1               # Automated driver service installation and removal script
```

---

## Build & Deployment

### Prerequisites
* Windows 10/11 x64 with **Intel VT-x** and **EPT** enabled in BIOS/UEFI.
* **Hyper-V / VBS / Memory Integrity** disabled so `ThinHypervisor` can claim VMX root ownership.
* Test Signing enabled (`bcdedit /set testsigning on` + reboot) for unsigned/test-signed WDK builds.

### Automated CI Build
Every push to `main` triggers the GitHub Actions workflow, compiling `ThinHypervisor.sys` with WDK/MSBuild, test-signing the binary, and packaging it alongside `deploy.ps1` and `verify_hypervisor.py` into `ThinHypervisor-x64.zip`.

### Running & Verifying (Administrator PowerShell)
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

# Install and start the Ring -1 hypervisor driver
.\deploy.ps1 -Action Install

# Run 10-second multi-core stealth, EPT, and VMCALL bridge verification
python .\verifier\verify_hypervisor.py 10

# Devirtualize all cores and unload cleanly
.\deploy.ps1 -Action Uninstall
```

### Sample Verification Output
```text
[+] ThinHypervisor Ring -1 katmaninda baslatildi.
[Stealth] HV_Bit=0 | CR4_VMXE=0 | YetkisizCPUID=Gizli | AuthKey=0xCAFEBABE
[Bridge]  Ring1_MemRead=DOGRULANDI (0x544848AE0687CBCB == 0x544848AE0687CBCB) | GuestCR3=0x11FA8C000 | BridgeCalls=2
[0s] Cekirdekler=16/16 | 4TPE (EPTP=0x000000068624701E) | TotalExits=165 | EptViol=0 | Status=Temiz
...
[+] ThinHypervisor devirtualize edildi ve kaldirildi.
```

---

## Disclaimer
This project is developed strictly for **educational and systems research purposes** to study Intel VT-x hardware virtualization, Extended Page Tables, and Windows kernel architecture.
