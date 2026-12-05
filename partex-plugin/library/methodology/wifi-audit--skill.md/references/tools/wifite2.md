# wifite2 — Automatizacion de Ataques

Automatiza: handshake capture, PMKID, WPS Pixie Dust/PIN, WEP, PMKID.

```bash
# Modo automatico (ataca todo lo que encuentra)
wifite2

# Solo redes WPS
wifite2 --wps-only

# Solo WPA2 (PMKID + handshake)
wifite2 --wpa

# Red especifica
wifite2 --bssid [BSSID]

# Con wordlist propia
wifite2 --dict /usr/share/wordlists/rockyou.txt

# Sin deauth (mas silencioso, espera handshake pasivo)
wifite2 --no-deauth

# Timeout por objetivo
wifite2 --wpa-attack-timeout 120

# Guardar handshakes en directorio
wifite2 --handshake-directory /tmp/handshakes/
```

## Cuando usar wifite2 vs manual
```
wifite2: auditorias rapidas, muchos objetivos, primero pass
Manual:  cuando wifite2 falla, ataques especificos, Enterprise, Evil Twin
```
