# kismet — Monitoreo Pasivo y WIDS

```bash
# Iniciar con interfaz en monitor
kismet -c wlan0mon

# Web UI: http://localhost:2501  (usuario: kismet / pass: kismet)

# Headless con logs completos
kismet -c wlan0mon \
  --log-prefix /tmp/kismet_$(date +%Y%m%d) \
  --log-types kismet,pcapng,csv,json

# Con GPS
gpsd -n /dev/ttyUSB0
kismet -c wlan0mon --gps gpsd:host=localhost,port=2947

# Leer captura offline
kismet -c file:/tmp/captura.pcapng
```

## Ventajas sobre airodump-ng
```
✓ WIDS integrado (alertas de deauth masivo, rogue APs)
✓ GPS → heatmaps de cobertura
✓ Detecta mas tipos: Bluetooth, Zigbee (con plugins)
✓ Exportacion rica en formatos
✓ Interfaz web en tiempo real
✓ Whitelist de BSSIDs para alertar sobre desconocidos
```
