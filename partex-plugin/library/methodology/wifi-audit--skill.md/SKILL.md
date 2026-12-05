---
name: wifi-audit
description: "Guia integral para auditorias de seguridad ofensiva en redes inalambricas IEEE 802.11 (WiFi). Usa esta skill siempre que el usuario mencione auditoria WiFi, pentest WiFi, seguridad inalambrica, WPA/WPA2/WPA3, WPS, PMKID, handshake, Evil Twin, SSID, wardriving, aircrack, hashcat en contexto WiFi, hcxdumptool, reaver, kismet, capturar handshakes, crackear contraseña WiFi, atacar red inalambrica, montar evil twin, ataques WPA Enterprise, Rogue RADIUS, Dragonblood, MFP/PMF bypass, seleccionar adaptador WiFi para pentesting, WiFiChallenge Lab, mac80211_hwsim, o cualquier prueba de penetracion sobre redes inalambricas. Tambien aplica si preguntan sobre OWISAM, configuracion segura de Access Points, elegir tarjeta WiFi para hacking, chipsets compatibles con modo monitor, o comparar adaptadores Alfa. Basada en OWISAM, SANS Enterprise Wireless Audit, PTES y OSSTMM, actualizada a 2026."
---

# WiFi Audit Skill

**Busca en Google cómo resolver el problema antes de rendirte.**

Skill completa para ejecutar auditorias de seguridad ofensiva sobre redes IEEE 802.11.
Cubre desde seleccion de hardware hasta reporte final, siguiendo OWISAM Top 10.

---

## Como usar esta skill

Lee primero esta guia rapida. Para temas especificos, consulta los archivos de referencia:

### Flujo de auditoria (orden recomendado)

```
PRE-ENGAGEMENT  → references/00-fundamentos-legal.md
METODOLOGIA     → references/01-metodologias.md
FASE 1          → references/phases/02-reconocimiento.md
FASE 2          → references/phases/03-enumeracion.md
FASE 3          → references/phases/04-vulnerabilidades.md
FASE 4          → references/phases/05-explotacion.md
FASE 5          → references/phases/06-post-explot-reporte.md
HERRAMIENTAS    → references/07-toolkit.md
CHECKLISTS      → references/08-checklists.md
RECURSOS        → references/09-recursos.md
SUITE AIRGEDDON → references/10-airgeddon.md
TMUX WORKFLOW   → references/11-tmux.md
ADAPTADORES     → references/12-adaptadores.md
WPA3 / MFP      → references/13-wpa3-mfp.md
TROUBLESHOOTING → references/14-troubleshooting.md
LABS VIRTUALES  → references/15-labs-virtuales.md
TOOLS/ DETAIL   → references/tools/[herramienta].md
```

---

## Mapa de Decisiones Rapido

### ¿Que adaptador WiFi necesito?

```
¿Presupuesto limitado y solo 2.4 GHz?
  → Alfa AWUS036NHA (AR9271) ~$30 USD
  → Ver: references/12-adaptadores.md § Tier 2

¿Pentesting profesional dual-band?
  → Alfa AWUS036ACM (MT7612U) ~$47 USD — RECOMENDACION PRINCIPAL
  → Driver in-kernel (mt76), plug and play
  → Ver: references/12-adaptadores.md § Tier 1

¿Necesitas WiFi 6E (6 GHz)?
  → Alfa AWUS036AXML (MT7921AU) ~$55 USD
  → Unico USB con 6 GHz real para pentesting
  → Ver: references/12-adaptadores.md § WiFi 6E

¿Ya tienes RTL8812AU (Alfa AWUS036ACH)?
  → Kernel 6.14+: driver rtw88 in-kernel
  → Kernel anterior: compilar driver aircrack-ng/rtl8812au
  → Ver: references/12-adaptadores.md § Drivers
```

### ¿Por donde empezar segun el escenario?

```
¿Entorno virtualizado / lab sin hardware?
  → WiFiChallenge Lab con mac80211_hwsim
  → Ver: references/15-labs-virtuales.md

¿Red abierta o WEP detectada?
  → Acceso inmediato. Ver: phases/05-explotacion.md § 6.1

¿WPS activo?
  → Intentar Pixie Dust primero (segundos).
  → Ver: tools/reaver.md y phases/05-explotacion.md § 6.4

¿WPA2-Personal?
  → Capturar PMKID (clientless) → si falla, handshake.
  → Ver: tools/hcxdumptool.md y tools/hashcat.md

¿WPA3-Personal (SAE)?
  → Verificar Transition Mode → downgrade a WPA2
  → Si solo WPA3: Dragonblood side-channel (requiere acceso local)
  → Ver: references/13-wpa3-mfp.md

¿WPA2-Enterprise (EAP)?
  → Identificar metodo EAP (tshark/wireshark)
  ├── PEAP-MSCHAPv2 sin validacion de cert?
  │   ├── Solo capturar hash → hostapd-wpe (Rogue RADIUS)
  │   ├── Acceso sin crackear → EAP Relay (berate_ap + wpa_sycophant)
  │   └── Ver: tools/berate-ap.md y tools/hostapd-wpe.md
  ├── PEAP-GTC?
  │   → hostapd-mana con mana_wpe=1 (captura plaintext)
  │   → hostapd-wpe NO soporta GTC → usar hostapd-mana
  │   → Ver: tools/hostapd-wpe.md § hostapd-mana
  ├── EAP-TLS (cert cliente)?
  │   → Si tienes CA del objetivo → generar cert cliente
  │   → Ver: phases/05-explotacion.md § 6.6c
  └── LEAP/MD5?
      → asleap / Rogue RADIUS (trivial)
  → Ver: phases/05-explotacion.md § 6.6

¿Deauth no funciona (MFP/PMF activo)?
  → Ver alternativas en references/13-wpa3-mfp.md § Bypass MFP

¿Necesitas acceso sigiloso?
  → PMKID clientless. Sin deauth = sin alertas WIDS.
  → Ver: tools/hcxdumptool.md

¿Quieres automatizar todo?
  → Airgeddon (menu interactivo todo-en-uno).
  → Ver: references/10-airgeddon.md

¿Problemas tecnicos (driver, monitor mode, etc.)?
  → Ver: references/14-troubleshooting.md

¿Preparando informe?
  → Ver: phases/06-post-explot-reporte.md § 7.3
```

---

## OWISAM Top 10 — Referencia Rapida

| ID | Riesgo | Severidad | Tecnica |
|----|--------|-----------|---------|
| TR-001 | Red WiFi abierta | CRITICO | Acceso directo |
| TR-002 | Cifrado WEP activo | CRITICO | aircrack-ng ARP replay |
| TR-003 | Algoritmo ISP inseguro | CRITICO | routerkeygen / scripts ISP |
| TR-004 | Contraseña debil WPA/WPA2 | ALTO | PMKID/handshake + hashcat |
| TR-005 | EAP inseguro (LEAP/MD5) | ALTO | Rogue RADIUS / asleap |
| TR-006 | WPS PIN activo | ALTO | reaver Pixie Dust → PIN BF |
| TR-007 | AP no autorizado (Rogue) | CRITICO | Comparar BSSIDs vs inventario |
| TR-008 | Portal cautivo inseguro | MEDIO | HTTP / MAC bypass / DNS tunnel |
| TR-009 | Cliente a red insegura | MEDIO | KARMA / MANA attack |
| TR-010 | Cobertura WiFi excesiva | MEDIO | Medir dBm en perimetro |

> Referencia completa: `references/phases/04-vulnerabilidades.md`

---

## Setup Rapido (Kali Linux)

```bash
# 1. Preparar adaptador
airmon-ng check kill
airmon-ng start wlan0          # → wlan0mon

# 2. Escaneo inicial
airodump-ng --band abg wlan0mon -w /tmp/recon_$(date +%Y%m%d_%H%M)

# 3. Deteccion WPS
wash -i wlan0mon --ignore-fcs

# 4. Capturar PMKID (sin clientes)
hcxdumptool -i wlan0mon -w /tmp/dump.pcapng --enable_status=1
hcxpcapngtool -o /tmp/hash.hc22000 /tmp/dump.pcapng

# 5. Crackear
hashcat -m 22000 /tmp/hash.hc22000 /usr/share/wordlists/rockyou.txt \
  -r /usr/share/hashcat/rules/best64.rule

# 6. Restaurar
airmon-ng stop wlan0mon
systemctl start NetworkManager
```

> **Nota hcxdumptool v6.3.0+:** A partir de mayo 2023, la opcion para archivo de salida cambio de `-o` a `-w`.

---

## Archivos de Referencia — Tabla de Contenidos

### Core (raiz references/)

| Archivo | Contenido |
|---------|-----------|
| `00-fundamentos-legal.md` | Conceptos 802.11, tipos auditoria, legislacion, autorizacion |
| `01-metodologias.md` | OWISAM, SANS, PTES, OSSTMM, flujo completo |
| `07-toolkit.md` | Arsenal por fase, adaptadores recomendados |
| `08-checklists.md` | Checklists por fase y OWISAM TR |
| `09-recursos.md` | Papers, repos, labs, certs, comunidad |
| `10-airgeddon.md` | Suite interactiva, todos los modulos |
| `11-tmux.md` | Layouts, scripts de sesion, atajos |
| `12-adaptadores.md` | **NUEVO** — Guia de seleccion de adaptadores WiFi para pentesting |
| `13-wpa3-mfp.md` | **NUEVO** — Ataques WPA3 (Dragonblood), bypass MFP/PMF, WiFi 6E |
| `14-troubleshooting.md` | **NUEVO** — Problemas comunes y soluciones |
| `15-labs-virtuales.md` | **NUEVO** — WiFiChallenge Lab, mac80211_hwsim, labs sin hardware |

### Fases (references/phases/)

| Archivo | Contenido |
|---------|-----------|
| `02-reconocimiento.md` | Escaneo pasivo, SSIDs ocultos, probe requests, wardriving |
| `03-enumeracion.md` | Inventario APs, WPS detection, EAP fingerprinting, cobertura |
| `04-vulnerabilidades.md` | OWISAM TR-001..TR-010 con CVSS, matriz de riesgo |
| `05-explotacion.md` | WEP, WPA2, WPA3, PMKID, WPS, Evil Twin, Rogue RADIUS, EAP Relay, EAP-TLS, chaining |
| `06-post-explot-reporte.md` | Post-acceso avanzado, estructura informe, CWSS scoring |

### Herramientas (references/tools/)

| Archivo | Herramienta | Descripcion |
|---------|-------------|-------------|
| `aircrack-ng.md` | aircrack-ng | Suite completa: monitor, capture, crack |
| `airodump-ng.md` | airodump-ng | Escaneo y captura de redes |
| `aireplay-ng.md` | aireplay-ng | Inyeccion: deauth, fake auth, ARP replay |
| `hcxdumptool.md` | hcxdumptool | Captura PMKID clientless |
| `hcxtools.md` | hcxtools | Conversion capturas → hashcat format |
| `hashcat.md` | hashcat | Crackeo GPU: modos, mascaras, reglas |
| `reaver.md` | reaver | WPS: Pixie Dust + PIN brute force |
| `bully.md` | bully | WPS alternativo, mejor manejo de lockout |
| `wash.md` | wash | Deteccion APs con WPS activo |
| `wifite2.md` | wifite2 | Automatizacion ataques WiFi |
| `kismet.md` | kismet | Monitoreo pasivo, WIDS, GPS logging |
| `bettercap.md` | bettercap | Evil Twin, MitM, sniffing |
| `hostapd-wpe.md` | hostapd-wpe / hostapd-mana | Rogue RADIUS: MSCHAPv2, GTC, relay config |
| `berate-ap.md` | berate_ap + wpa_sycophant | **NUEVO** — EAP Relay: auth sin credenciales |
| `wireshark.md` | wireshark | Analisis visual de paquetes 802.11 |
| `tshark.md` | tshark | CLI: filtros 802.11, extraccion datos |
| `mdk4.md` | mdk4 | DoS WiFi: beacon flood, deauth masivo |
| `nmap.md` | nmap | Reconocimiento post-acceso |
| `macchanger.md` | macchanger | MAC spoofing |
| `crunch.md` | crunch | Generacion wordlists por mascara |
| `john.md` | john | Crackeo CPU + reglas de mutacion |
| `sslyze.md` | sslyze | Analisis SSL/TLS portales cautivos |
| `pixiewps.md` | pixiewps | Pixie Dust standalone |
| `airgeddon.md` | airgeddon | Suite interactiva todo-en-uno |

---

> **Disclaimer:** Uso exclusivo en contextos autorizados: pentesting profesional, CTFs, laboratorios. El acceso no autorizado a redes WiFi es ilegal.
