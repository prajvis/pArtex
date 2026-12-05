---
name: offensive-iot-rtos
description: "RTOS and MCU offensive notes — FreeRTOS task/stack overflow exploitation without MMU, Zephyr MPU/MMU configuration gaps, ESP-IDF Wi-Fi/BLE/OTA attack surface, ThreadX/Mbed/QNX pointers, SWD/JTAG firmware extraction, and Ghidra/Binary Ninja Cortex-M/Xtensa reversing. Use when the target runs an RTOS or bare-metal firmware rather than embedded Linux."
---

# RTOS / MCU Offensive Notes

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

No MMU often means memory corruption → reliable control. RTOS targets are smaller than Linux IoT images but debug ports and OTA chains are rich.

Parent: [`offensive-iot`](../offensive-iot/SKILL.md). Extraction: [`offensive-iot-hardware`](../offensive-iot-hardware/SKILL.md). Linux rootfs work: [`offensive-iot-firmware`](../offensive-iot-firmware/SKILL.md).

## Quick Workflow

1. Identify MCU + RTOS from silkscreen, SDK strings, or SVD packs
2. Dump flash via SWD/JTAG (or vendor ISP) if RDP unset
3. Load in Ghidra with correct arch (Cortex-M, Xtensa, RISC-V)
4. Map tasks, IPC queues, network stacks, OTA parsers
5. Exploit unbounded copies / unchecked BLE/Wi-Fi inputs / OTA parsing

---

## RTOS Landscape

| RTOS | Notes |
|---|---|
| FreeRTOS | Ubiquitous; tasks share address space; stack overflow → PC control |
| Zephyr | Optional MPU/MMU — verify Kconfig actually enabled in build |
| ESP-IDF | FreeRTOS on ESP32; Wi-Fi/BLE + OTA + secure boot v2 |
| ThreadX | Azure RTOS lineage; often closed components |
| Mbed OS / MicroEJ | C/Java mix — bridge confusion |
| QNX | Serial `pdebug` on older builds ≈ root debug shell |

```bash
strings fw.bin | grep -iE 'FreeRTOS|Zephyr|ESP-IDF|ThreadX|vTaskStartScheduler'
```

---

## Extract Firmware from MCU

```bash
openocd -f interface/jlink.cfg -f target/stm32f4x.cfg \
  -c "init; halt; flash read_bank 0 fw.bin 0 0x100000; exit"

# Espressif
esptool.py -p /dev/ttyUSB0 read_flash 0 0x400000 esp_flash.bin

# Atmel SAM-BA style
sam-ba -p /dev/ttyACM0 -d at91sam7s256 -a "read_flash(0,0x40000,fw.bin)"
```

If readout protection is enabled, document it; authorized fault-injection may clear RDP on some families (destructive).

---

## FreeRTOS Attack Notes

- **No process isolation** — one overflow corrupts adjacent task stacks / heap
- Ring buffers / UART / network packet handlers frequently lack length checks
- `configCHECK_FOR_STACK_OVERFLOW` may be disabled in release builds
- Hook `vApplicationStackOverflowHook` absence = silent corruption
- IPC: queue send with oversized payload → heap metadata smash

Reversing focus: `xTaskCreate` sites (stack sizes), parsers on external I/O, crypto keys in `.rodata`.

---

## Zephyr Notes

- Check whether `CONFIG_USERSPACE` / MPU regions are on — many products ship supervisor-only
- Syscall surface if userspace enabled — fuzz syscall wrappers
- Network stack (BSD sockets / OpenThread) historically CVE-active
- DeviceTree overlays reveal enabled peripherals and shell backends (`shell_uart`)

```bash
# Zephyr shell over UART is a common "root console" equivalent
# Look for CONFIG_SHELL=y in build artifacts / strings
```

---

## ESP-IDF / ESP32

| Surface | Attack |
|---|---|
| UART download mode | Strap pins → `esptool` reflash |
| OTA | Unsigned / rollback / partial verify |
| Secure Boot v2 | Strong when correctly fused; mis-burnt eFuses = bypass |
| NVS | Keys/Wi-Fi PSK in NVS partitions — dump & decode |
| BLE/Wi-Fi | SoftAP defaults, WPS-like flows, open GATT |

```bash
esptool.py image_info app.bin
esp_idf nvs_partition_gen / dump tools for NVS key material
```

---

## Reverse Engineering Workflow

```bash
file fw.bin
# Cortex-M: vector table at 0x0 or 0x08000000 — SP/PC first words
# Load base correctly in Ghidra; apply SVD for MMIO names
```

Hunt:

- Hardcoded BLE passkeys / Wi-Fi PSKs
- OTA RSA/AES keys in flash
- Debug shells compiled in (`shell`, `cli`, `console`)
- `strcpy`/`memcpy` on packet length fields
- Authentication toggles (`auth_bypass`, `factory_mode`)

---

## Exploitation Patterns

1. **Crash → control:** overflow into return address / saved LR on Cortex-M
2. **No ASLR / NX optional:** ROP less common; direct shellcode in RWX SRAM often works
3. **Persistence:** reflash app partition; dual-OTA slot swap
4. **Pivot:** abuse radio (BLE write → UART bridge) to attack host SoC Linux side on combo devices

Bare-metal CTF practice: microcorruption.com (MSP430) for mindset.

---

## Engagement Cheatsheet

```
[ ] Identify MCU/RTOS; check RDP/fuse state
[ ] SWD/JTAG/ISP dump
[ ] Ghidra load + strings for keys/shells
[ ] Map external parsers (BLE/Wi-Fi/UART/OTA)
[ ] Test overflow / auth bypass / OTA integrity
[ ] Document fuse & secure-boot posture
```

---

## Key References

- FreeRTOS / Zephyr security advisories
- Espressif Secure Boot & Flash Encryption docs
- HackTricks hardware / firmware sections (MCU dump patterns)
- Microcorruption Embedded Security CTF
- Ghidra SVD / SVD-Loader plugins
