# wireshark — Analisis Visual de Paquetes

## Filtros 802.11 Esenciales

```
# Beacons
wlan.fc.type_subtype == 0x08

# Probe Requests
wlan.fc.type_subtype == 0x04

# Probe Responses
wlan.fc.type_subtype == 0x05

# Deauth frames
wlan.fc.type_subtype == 0x0c

# EAPOL (WPA handshake)
eapol

# EAP (Enterprise auth)
eap

# Por BSSID
wlan.bssid == aa:bb:cc:dd:ee:ff

# HTTP POST (credenciales en texto claro)
http.request.method == "POST"

# Filtro combinado: beacons de una red especifica
wlan.fc.type_subtype == 0x08 && wlan.ssid == "NombreRed"
```

## Uso desde CLI
```bash
# Captura directa
wireshark -i wlan0mon -k

# Abrir captura
wireshark captura.pcap

# Usar tshark para automatizacion (ver tools/tshark.md)
```
