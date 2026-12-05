# Fase 3 — Analisis de Vulnerabilidades

**Objetivo:** Mapear hallazgos vs OWISAM. Asignar severidad. Preparar plan de explotacion.

---

## OWISAM Top 10 — Analisis Completo

### TR-001: Red Abierta | CRITICO | CVSS 9.6

```bash
grep "OPN" scan-01.csv     # deteccion inmediata
# Impacto: acceso sin credenciales, captura total de trafico, MitM
```

### TR-002: WEP Activo | CRITICO | CVSS 8.8

```bash
grep "WEP" scan-01.csv
# Vectores: FMS/KoreK (5k IVs), PTW (85k IVs)
# Crack en < 5 minutos con ARP replay
```

### TR-003: Algoritmo ISP Inseguro | CRITICO

```bash
# Identificar ISP por patron SSID
echo "[SSID]" | grep -iE "WLAN_|vodafone_|JAZZTEL_|movistar_|claro_|telmex_"
# Si patron conocido: probar routerkeygen o script especifico del ISP
```

### TR-004: Contraseña WPA/WPA2 Debil | ALTO

```bash
# Prueba rapida defaults ISP
hashcat -m 22000 hash.hc22000 isp_defaults.txt --quiet

# Top WiFi passwords comunes
hashcat -m 22000 hash.hc22000 top_wifi.txt

# Si crackeable = ALTO | No crackeable en tiempo razonable = BAJO
```

### TR-005: EAP Inseguro | ALTO

| Metodo | Vulnerabilidad | Accion |
|--------|---------------|--------|
| LEAP (17) | Challenge/response MD5 crackeable | asleap / hashcat |
| EAP-MD5 (4) | Sin auth mutua → MITM | Rogue RADIUS |
| PEAP sin cert | Captura MSCHAPv2 | hostapd-wpe |

### TR-006: WPS PIN Activo | ALTO

```bash
wash -i wlan0mon  # detectar
# Chipsets vulnerables Pixie Dust: Ralink RT5370/RT3070, MT7620, BCM4325
# Si Lck=No → intentar Pixie Dust inmediatamente
```

### TR-007: AP No Autorizado | CRITICO

Impacto: bypass de controles, acceso no monitorizado, posible exfiltracion.
Ver deteccion en `phases/03-enumeracion.md`

### TR-008: Portal Cautivo Inseguro | MEDIO

- Portal HTTP: credenciales en texto claro
- MAC spoofing: `macchanger -r wlan0` → si accede = bypass total
- DNS tunneling: `nslookup google.com [DNS_RED]` → si responde = vulnerable

### TR-009: Cliente a Red Insegura | MEDIO

```bash
# Probe requests a redes abiertas = vulnerable a KARMA
tshark -r captura.pcapng -Y "wlan.fc.type_subtype == 0x04" \
  -T fields -e wlan.sa -e wlan.ssid | grep -v "WPA\|WPA2\|Corp"
```

### TR-010: Cobertura Excesiva | MEDIO

- Umbral: > -80 dBm fuera del perimetro = riesgo
- Facilita todos los demas ataques desde espacio publico

---

## Matriz de Riesgo

```
                    IMPACTO
              Bajo  Medio  Alto  Critico
Prob  Alta  |  M  |  A   |  C  |   C   | ← TR-001, TR-004, TR-006, TR-010
      Media |  B  |  M   |  A  |   C   | ← TR-003, TR-005, TR-007, TR-008
      Baja  |  B  |  B   |  M  |   A   | ← TR-002, TR-009
```

---

## Prioridad de Explotacion

```
P1 — Mayor impacto / facilidad:
  1. Red abierta → acceso inmediato
  2. WEP → crackeo en minutos
  3. WPS Pixie Dust → crackeo en segundos
  4. Defaults ISP → automatizable

P2 — Impacto alto:
  5. WPS PIN BF → minutos/horas
  6. WPA2 contraseña debil → horas segun GPU

P3 — Requiere mas tecnica:
  7. LEAP / EAP inseguro → Rogue RADIUS
  8. PEAP sin validacion cert → Rogue RADIUS
  9. Evil Twin → social + tecnico
```

---

## CWSS Scoring (OWISAM)

```
REX (alcance): L=Local | A=Adjacent | N=Network
AC  (complejidad): L=Low | M=Medium | H=High
CR  (credenciales): N=None | U=User | A=Admin

WPS Pixie Dust:  REX=A, AC=L, CR=N → CWSS ~9.2 (Critico)
Contraseña debil: REX=A, AC=M, CR=N → CWSS ~7.5 (Alto)
Cobertura excesiva: REX=A, AC=L, CR=N (facilita) → CWSS ~4.0 (Medio)
```
