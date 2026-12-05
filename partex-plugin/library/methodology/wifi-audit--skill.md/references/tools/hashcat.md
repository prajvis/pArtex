# hashcat — Crackeo GPU

## Modos WiFi
```bash
hashcat -m 22000 hash.hc22000 wordlist.txt        # WPA2/PMKID (principal)
hashcat -m 2500  hash.hccapx  wordlist.txt        # WPA-PBKDF2 legacy
hashcat -m 5600  "user::domain:ch:resp" wl.txt   # MSCHAPv2 (Enterprise)
```

## Tipos de Ataque
```bash
# -a 0: Diccionario
hashcat -m 22000 hash.hc22000 rockyou.txt

# -a 0 + reglas
hashcat -m 22000 hash.hc22000 rockyou.txt -r /usr/share/hashcat/rules/best64.rule

# -a 3: Fuerza bruta
hashcat -m 22000 hash.hc22000 -a 3 ?d?d?d?d?d?d?d?d     # 8 digitos
hashcat -m 22000 hash.hc22000 -a 3 ?l?l?l?l?d?d?d?d     # 4 letras + 4 num
hashcat -m 22000 hash.hc22000 -a 3 --increment ?a?a?a?a?a?a?a?a

# -a 6: Hibrido wordlist + mascara sufijo
hashcat -m 22000 hash.hc22000 -a 6 rockyou.txt ?d?d?d?d
```

## Mascaras
```
?l = a-z   ?u = A-Z   ?d = 0-9   ?s = especiales   ?a = todos imprimibles
```

## Flags Utiles
```
-w [1-4]        workload profile (4=max GPU)
-O              optimized kernels
--status        status periodico
--status-timer=30
--show          mostrar crackeados
--left          mostrar sin crackear
-d [N]          GPU especifico
```

## Velocidades Referencia
```
CPU i7-12700:    ~50,000 H/s
RTX 3090:     ~2,000,000 H/s
RTX 4090:     ~4,500,000 H/s

rockyou.txt (14.3M) en RTX 3090: ~7 segundos
8 digitos BF en RTX 3090: < 1 segundo
```
