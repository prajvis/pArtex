# airodump-ng — Captura y Escaneo

## Comandos
```bash
airodump-ng wlan0mon                                           # escaneo general
airodump-ng --band abg wlan0mon                               # todas las bandas
airodump-ng -c 6 --bssid [BSSID] -w captura wlan0mon         # captura dirigida
airodump-ng -c 6 --bssid [BSSID] -w cap --output-format csv,pcap,json wlan0mon
```

## Flags
```
-c [canal]            canal especifico
--bssid [MAC]         filtrar por AP
-w [prefijo]          archivo de salida
--band [a|b|g|abg]    banda de frecuencia
--output-format       csv,pcap,xml,json
--manufacturer        mostrar fabricante
--wps                 mostrar info WPS
```

## Columnas Output
```
BSSID    MAC del AP
PWR      dBm: -40/-60=excelente, -75/-90=debil
#Data    paquetes de datos (actividad)
CH       canal
ENC      OPN/WEP/WPA/WPA2/WPA3
CIPHER   CCMP(AES)/TKIP
AUTH     PSK/MGT
ESSID    nombre de la red
STATION  MAC del cliente (seccion inferior)
Probe    SSIDs que el cliente busca
```
