# john — Crackeo CPU + Reglas

```bash
# WPA desde captura (convertir primero con hcxpcapngtool)
john --wordlist=rockyou.txt --format=wpapsk hash.hc22000

# MSCHAPv2 (Enterprise)
john --format=netntlmv2 --wordlist=rockyou.txt hashes.txt

# Con reglas
john --wordlist=rockyou.txt --rules=best64 hash.txt

# Fuerza bruta
john --incremental hash.txt

# Restaurar sesion
john --restore

# Ver crackeadas
john --show hash.txt
```

## Reglas Utiles
```bash
# Generar variaciones de una palabra
echo "empresa" | john --stdin --rules=best64 --stdout | head -20
```

## john vs hashcat
```
john:    CPU, mas sencillo, buenas reglas propias
hashcat: GPU, MUCHO mas rapido para WPA2
         Usar hashcat para WPA/PMKID, john para otros hashes
```
