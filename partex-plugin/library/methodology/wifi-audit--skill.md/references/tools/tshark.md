# tshark — Analisis CLI de Paquetes 802.11

## Filtros Clave
```bash
# Beacons (APs transmitiendo)
tshark -r cap.pcap -Y "wlan.fc.type_subtype == 0x08" -T fields -e wlan.bssid -e wlan.ssid

# Probe Requests (clientes buscando redes)
tshark -r cap.pcap -Y "wlan.fc.type_subtype == 0x04" -T fields -e wlan.sa -e wlan.ssid

# Deauth frames
tshark -r cap.pcap -Y "wlan.fc.type_subtype == 0x0c" -T fields -e wlan.bssid -e wlan.da

# EAPOL (handshake WPA)
tshark -r cap.pcap -Y "eapol" -T fields -e frame.time -e wlan.sa -e wlan.da

# Metodos EAP (Enterprise)
tshark -r cap.pcap -Y "eap" -T fields -e eap.type -e eap.identity | sort | uniq -c

# POST HTTP (trafico post-MitM)
tshark -r cap.pcap -Y "http.request.method == POST" -T fields -e http.host -e urlencoded-form.value

# Por BSSID
tshark -r cap.pcap -Y "wlan.bssid == aa:bb:cc:dd:ee:ff"
```

## Flags
```
-i [iface]   captura en vivo
-r [file]    leer captura
-w [file]    guardar
-Y [filtro]  display filter (sintaxis Wireshark)
-T fields    salida en campos
-e [campo]   campo a mostrar
-E separator=,  separador CSV
-q           silencioso
```
