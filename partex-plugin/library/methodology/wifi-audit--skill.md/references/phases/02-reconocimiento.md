# Fase 1 — Reconocimiento

**Objetivo:** Construir mapa completo del entorno inalambrico. Fase totalmente pasiva.

**Output:** Lista de APs, clientes, SSIDs ocultos, probe requests, mapa de cobertura.

---

## Preparacion

```bash
airmon-ng check kill           # matar procesos interferentes
airmon-ng start wlan0          # activar modo monitor → wlan0mon
iwconfig wlan0mon              # verificar Mode:Monitor
aireplay-ng --test wlan0mon    # verificar inyeccion (opcional)
```

---

## Escaneo Inicial

```bash
# Todas las bandas
airodump-ng --band abg wlan0mon -w /tmp/recon_$(date +%Y%m%d_%H%M) \
  --output-format csv,pcap,json

# Solo 2.4 GHz
airodump-ng --band bg wlan0mon

# Solo 5 GHz
airodump-ng --band a wlan0mon

# Dejar correr MINIMO 10-15 min por banda
```

### Columnas airodump-ng

```
BSSID   → MAC del AP
PWR     → Potencia (dBm): -40/-60 excelente, -75/-90 debil
#Data   → Paquetes de datos (actividad)
CH      → Canal WiFi
ENC     → OPN / WEP / WPA / WPA2 / WPA3
CIPHER  → CCMP (AES) / TKIP
AUTH    → PSK / MGT (Enterprise)
ESSID   → Nombre de la red

Clientes:
STATION → MAC del cliente
Probe   → SSIDs que el cliente busca (redes preferidas)
```

### Kismet (monitoreo profundo)

```bash
kismet -c wlan0mon --log-prefix /tmp/kismet_$(date +%Y%m%d) \
  --log-types kismet,pcapng,csv,json

# Web UI: http://localhost:2501  (kismet/kismet)
# Ventajas: WIDS integrado, GPS, mas tipos de dispositivos
```

---

## SSIDs Ocultos (OWISAM-DI-002)

```bash
# Metodo 1: Probe responses cuando cliente se reconecta (pasivo)
tshark -i wlan0mon -Y "wlan.fc.type_subtype == 0x05" \
  -T fields -e wlan.bssid -e wlan.ssid

# Metodo 2: Probe requests de clientes — revelan SSIDs conocidos
tshark -i wlan0mon -Y "wlan.fc.type_subtype == 0x04 && wlan.ssid != ''" \
  -T fields -e wlan.sa -e wlan.ssid | grep -v "^$"

# Metodo 3: Deauth forzada (ACTIVO — requiere autorizacion)
aireplay-ng -0 3 -a [BSSID_OCULTO] wlan0mon
# Al reconectarse el cliente → probe request revela el SSID
```

---

## Captura de Probe Requests

```bash
# CSV continuo
tshark -i wlan0mon -Y "wlan.fc.type_subtype == 0x04" \
  -T fields -e frame.time -e wlan.sa -e wlan.ssid \
  -E separator="," > /tmp/probes_$(date +%Y%m%d_%H%M).csv

# Resumen: MAC → SSIDs buscados
tshark -r captura.pcapng -Y "wlan.fc.type_subtype == 0x04" \
  -T fields -e wlan.sa -e wlan.ssid | sort | uniq -c | sort -rn
```

---

## Wardriving / Cobertura

```bash
# Medir potencia en perimetro exterior
# Caminar el edificio registrando PWR para el AP objetivo:
watch -n 2 'airodump-ng --band abg wlan0mon 2>/dev/null | grep "[TARGET_BSSID]"'

# Umbral OWISAM-TR-010: > -80 dBm fuera del perimetro = RIESGO

# Con GPS (Kismet):
gpsd -n /dev/ttyUSB0
kismet -c wlan0mon --gps gpsd:host=localhost,port=2947
```

---

## OUI Lookup (Fabricante por MAC)

```bash
apt install ieee-data

# Lookup individual
grep -i "AA:BB:CC" /usr/share/ieee-data/oui.txt

# Lookup masivo desde CSV de airodump
awk -F',' 'NR>2 && NF>5 {print $1}' scan-01.csv | sort -u | while read mac; do
  oui=$(echo $mac | tr -d ':' | cut -c1-6)
  vendor=$(grep -i "$oui" /usr/share/ieee-data/oui.txt | head -1 | awk -F'\t' '{print $3}')
  echo "$mac → ${vendor:-Unknown}"
done
```

---

## Output Esperado

```
/audit/[fecha]/[cliente]/reconocimiento/
├── airodump_scan.cap
├── airodump_scan.csv
├── kismet_logs/
├── probe_requests.csv
├── inventario_aps_inicial.md
└── notas_campo.md
```
