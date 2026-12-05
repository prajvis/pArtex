# hcxtools — Conversion y Analisis

## hcxpcapngtool
```bash
# Conversion a formato hashcat (hc22000)
hcxpcapngtool -o hash.hc22000 dump.pcapng

# Con exportacion de metadata
hcxpcapngtool -o hash.hc22000 -E ssids.txt -I bssids.txt dump.pcapng

# Ver resumen sin convertir
hcxpcapngtool dump.pcapng 2>&1 | head -30
```

## hcxhashtool
```bash
# Filtrar por ESSID
hcxhashtool -i hash.hc22000 --essid-list=targets.txt -o filtered.hc22000

# Informacion del hash
hcxhashtool -i hash.hc22000 --info=stdout
```

## Formato hc22000
```
WPA*02*[PMKID]*[BSSID]*[ClientMAC]*[SSID_hex]*[MsgPair]*[EAPOL]

# Crackear:
hashcat -m 22000 hash.hc22000 wordlist.txt
```
