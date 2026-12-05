# macchanger — MAC Spoofing

```bash
# Interfaz debe estar DOWN
ip link set wlan0 down

macchanger -r wlan0         # MAC aleatoria
macchanger -m AA:BB:CC:DD:EE:FF wlan0   # MAC especifica
macchanger -s wlan0         # ver MAC actual
macchanger -p wlan0         # restaurar MAC original

ip link set wlan0 up
```

## Uso en Auditoria
```bash
# Anonimato durante escaneo
ip link set wlan0mon down
macchanger -r wlan0mon
ip link set wlan0mon up

# Evasion de portal cautivo por MAC
macchanger -m [MAC_CLIENTE_AUTORIZADO] wlan0
```
