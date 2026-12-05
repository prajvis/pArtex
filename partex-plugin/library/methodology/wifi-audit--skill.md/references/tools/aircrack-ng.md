# aircrack-ng — Suite Completa 802.11

## airmon-ng
```bash
airmon-ng check kill          # matar procesos interferentes
airmon-ng start wlan0         # activar monitor → wlan0mon
airmon-ng stop wlan0mon       # restaurar managed
airmon-ng                     # ver interfaces
```

## aircrack-ng
```bash
aircrack-ng captura.cap                                # verificar handshake / crack WEP
aircrack-ng -w rockyou.txt -b [BSSID] captura.cap    # WPA diccionario
aircrack-ng -w rockyou.txt *.cap                      # multiples archivos
aircrack-ng -l clave.txt captura.cap                  # guardar clave en archivo
```

## Flags
```
-w [wordlist]   diccionario
-b [BSSID]      filtrar por AP
-e [ESSID]      filtrar por nombre
-q              silencioso
-l [archivo]    guardar clave
```
