# nmap — Reconocimiento Post-Acceso

## Comandos
```bash
nmap -sn 192.168.1.0/24                         # hosts activos
nmap -F 192.168.1.0/24                          # scan rapido
nmap -sV -sC 192.168.1.1                        # servicios + scripts
nmap --script http-default-accounts [RANGO]/24  # creds por defecto
nmap --script snmp-info [GATEWAY]               # info SNMP del AP
nmap --script smb-enum-shares [RANGO]/24        # shares SMB
nmap --script http-title [RANGO]/24             # titulos paneles web
```

## Flags
```
-sn    ping scan (no puertos)
-sV    version detection
-sC    default scripts
-O     OS detection
-p-    todos los puertos
-F     top 100 puertos
-T4    timing agresivo
-oN    output texto
-oX    output XML
```
