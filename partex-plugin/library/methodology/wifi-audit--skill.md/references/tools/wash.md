# wash — Deteccion WPS Activo

```bash
wash -i wlan0mon                   # escaneo basico
wash -i wlan0mon --ignore-fcs      # ignorar errores FCS (recomendado)
wash -i wlan0mon -C                # alternativa --ignore-fcs
wash -i wlan0mon -o wps.txt        # guardar resultado
wash -i wlan0mon -c 6              # canal especifico
```

## Columnas
```
BSSID     MAC del AP
Channel   Canal WiFi
dBm       Potencia
WPS       Version: 1.0 / 2.0
Lck       Locked: Yes=bloqueado, No=abierto
Vendor    Fabricante
ESSID     Nombre de la red
```

## Notas
```
Lck=Yes: bloqueado por intentos previos → esperar ~1h
WPS 2.0: mas resistente a Pixie Dust, PIN BF sigue funcionando
```
