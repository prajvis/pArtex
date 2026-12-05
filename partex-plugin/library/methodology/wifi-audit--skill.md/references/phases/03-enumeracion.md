# Fase 2 — Enumeracion y Escaneo

**Objetivo:** Inventario completo. Superficie de ataque por AP. Semi-activo.

---

## Inventario de APs — Template

| Campo | AP 1 | AP 2 |
|-------|------|------|
| BSSID | | |
| ESSID | | |
| Canal | | |
| Banda | | |
| Cifrado | | |
| Auth | | |
| WPS | | |
| PWR (dBm) | | |
| Clientes | | |
| Fabricante | | |
| Autorizado | Si/No | Si/No |

```bash
# Extraer APs del CSV de airodump
awk 'NR>2 && /^([0-9A-F]{2}:){5}[0-9A-F]{2}/ && NF>5' scan-01.csv | \
  awk -F',' '{printf "BSSID:%-20s CH:%-4s ENC:%-8s SSID:%s\n", $1,$4,$6,$14}'

# Contar por tipo de cifrado
awk -F',' 'NR>2 && NF>5 {print $6}' scan-01.csv | sort | uniq -c | sort -rn
```

---

## Deteccion WPS (OWISAM-TR-006)

```bash
# wash — herramienta especifica WPS
wash -i wlan0mon
wash -i wlan0mon --ignore-fcs      # con tolerancia a errores FCS
wash -i wlan0mon -o wps_scan.txt   # guardar resultado

# Columnas: BSSID | CH | dBm | WPS version | Lck | Vendor | ESSID
# Lck=Yes: AP bloqueo intentos → esperar ~1 hora

# Deteccion manual con tshark
tshark -r captura.pcapng \
  -Y "wlan.fc.type_subtype == 0x08 && wps.wifi_protected_setup_state" \
  -T fields -e wlan.bssid -e wlan.ssid -e wps.version
```

---

## Identificacion Metodos EAP (Enterprise)

```bash
# Captura dirigida al AP enterprise
airodump-ng -c [CANAL] --bssid [BSSID] -w enterprise_cap wlan0mon

# Analizar metodos EAP
tshark -r enterprise_cap.pcapng -Y "eap" \
  -T fields -e frame.time -e wlan.sa -e eap.type -e eap.identity

# Tipos EAP clave:
# 13 = EAP-TLS     (cert requerido — seguro)
# 21 = EAP-TTLS    (tunnel TLS — seguro)
# 25 = PEAP        (depende de validacion cert)
# 17 = LEAP        (CRITICO — MUY vulnerable)
#  4 = EAP-MD5     (sin tunnel — vulnerable)
```

---

## Deteccion Rogue APs (OWISAM-TR-007)

```bash
# Comparar BSSIDs capturados vs lista blanca del cliente
grep "[SSID_EMPRESA]" scan-01.csv | awk -F',' '{print $1}' > detected.txt
comm -23 <(sort detected.txt) <(sort authorized_bssids.txt)
# Lo que aparece = BSSIDs no autorizados transmitiendo el SSID de la empresa
```

---

## Medicion Cobertura (OWISAM-TR-010)

```bash
# Script de muestreo continuo exterior
while true; do
  PWR=$(airodump-ng --band abg wlan0mon 2>/dev/null | grep "[BSSID]" | awk '{print $8}')
  echo "$(date +%H:%M:%S) → $PWR dBm"
  sleep 5
done

# Umbral: > -80 dBm fuera del perimetro = cobertura excesiva
```

---

## Clasificacion Superficie de Ataque

```
CRITICO (atacar primero):
  - Red abierta (OPN)
  - WEP activo
  - WPS activo con Pixie Dust probable

ALTO:
  - WPA2 con contraseña potencialmente debil
  - WPS activo (PIN BF)
  - EAP inseguro (LEAP)

MEDIO:
  - Portal cautivo sin HTTPS
  - Cobertura excesiva
  - SSID revela informacion sensible
```
