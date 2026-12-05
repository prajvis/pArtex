# 07 — Toolkit: Arsenal por Fase

## Setup Inicial (Kali Linux)

```bash
apt update && apt install -y \
  aircrack-ng hcxdumptool hcxtools hashcat \
  reaver bully wifite2 kismet bettercap \
  hostapd-wpe wireshark tshark mdk4 nmap \
  macchanger crunch john sslyze pixiewps \
  dnsmasq hostapd wash responder

# SecLists wordlists
git clone https://github.com/danielmiessler/SecLists /usr/share/seclists

# wacker (brute force WPA3-SAE)
git clone https://github.com/blunderbuss-wctf/wacker /opt/wacker
```

### Drivers (si necesitas driver externo para RTL8812AU)

```bash
# Solo necesario si kernel < 6.14
apt install -y dkms linux-headers-$(uname -r) build-essential
git clone https://github.com/aircrack-ng/rtl8812au /tmp/rtl8812au
cd /tmp/rtl8812au && make dkms_install
```

> Para guia completa de adaptadores y drivers: `references/12-adaptadores.md`

---

## Herramientas por Fase

### Fase 1 — Reconocimiento

| Herramienta | Uso | Referencia |
|-------------|-----|-----------|
| `airmon-ng` | Activar modo monitor | tools/aircrack-ng.md |
| `airodump-ng` | Escaneo pasivo | tools/airodump-ng.md |
| `kismet` | Monitoreo profundo + logs | tools/kismet.md |
| `tshark` | Probe requests en tiempo real | tools/tshark.md |

### Fase 2 — Enumeracion

| Herramienta | Uso | Referencia |
|-------------|-----|-----------|
| `wash` | Detectar WPS activo | tools/wash.md |
| `tshark` | Identificar metodos EAP | tools/tshark.md |
| `macchanger` | MAC spoofing para pruebas | tools/macchanger.md |
| `iw` | Detectar MFP/PMF | references/13-wpa3-mfp.md |

### Fase 4 — Explotacion

| Herramienta | Uso | Referencia |
|-------------|-----|-----------|
| `aireplay-ng` | Deauth, fake auth, inyeccion | tools/aireplay-ng.md |
| `hcxdumptool` | Captura PMKID clientless | tools/hcxdumptool.md |
| `hashcat` | Crackeo GPU WPA2/WPA3/PMKID | tools/hashcat.md |
| `reaver` | WPS PIN + Pixie Dust | tools/reaver.md |
| `bully` | WPS PIN alternativo | tools/bully.md |
| `bettercap` | Evil Twin, MitM | tools/bettercap.md |
| `hostapd-wpe` | Rogue RADIUS (MSCHAPv2) | tools/hostapd-wpe.md |
| `hostapd-mana` | Rogue RADIUS (GTC + relay) | tools/hostapd-wpe.md |
| `berate_ap` | EAP Relay (rogue AP wrapper) | tools/berate-ap.md |
| `wpa_sycophant` | EAP Relay (supplicant relay) | tools/berate-ap.md |
| `wifite2` | Automatizacion | tools/wifite2.md |
| `mdk4` | DoS WiFi, CSA attack | tools/mdk4.md |
| `airgeddon` | Suite interactiva all-in-one | tools/airgeddon.md |
| `wacker` | Brute force WPA3-SAE (online) | references/13-wpa3-mfp.md |

### Post-Explotacion

| Herramienta | Uso | Referencia |
|-------------|-----|-----------|
| `nmap` | Reconocimiento red interna | tools/nmap.md |
| `responder` | LLMNR/NBT-NS poisoning | phases/06-post-explot-reporte.md |
| `john` | Crackeo CPU + reglas | tools/john.md |

---

## Seleccion Rapida de Adaptador

```
¿Que necesitas?
├── Aprender/Lab → Alfa AWUS036NHA (AR9271) ~$30
├── Profesional dual-band → Alfa AWUS036ACM (MT7612U) ~$47
├── WiFi 6E → Alfa AWUS036AXML (MT7921AU) ~$55
└── Segundo adaptador (Evil Twin) → Alfa AWUS036ACHM (MT7610U) ~$40
```

> Guia completa de seleccion: `references/12-adaptadores.md`

## Adaptadores WiFi Recomendados 2025-2026

| Adaptador | Chipset | Banda | Driver | Uso |
|-----------|---------|-------|--------|-----|
| Alfa AWUS036ACM | MT7612U | 2.4/5G | mt76 (in-kernel) | **Recomendacion principal** |
| Alfa AWUS036ACHM | MT7610U | 2.4/5G | mt76 (in-kernel) | Compacto, 2do adaptador |
| Alfa AWUS036AXML | MT7921AU | 2.4/5/6G | mt7921u (in-kernel) | WiFi 6E |
| Alfa AWUS036ACH | RTL8812AU | 2.4/5G | rtw88 (kernel 6.14+) | Legacy popular |
| Alfa AWUS036NHA | AR9271 | 2.4G | ath9k_htc (in-kernel) | Clasico, muy estable |

```bash
# Verificar adaptador
iw list | grep -A 5 "Supported interface modes"
# Debe incluir: * monitor

# Test de inyeccion
aireplay-ng --test wlan0
```
