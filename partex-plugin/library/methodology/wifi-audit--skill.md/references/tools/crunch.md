# crunch — Generacion de Wordlists

```bash
# Sintaxis: crunch [min] [max] [charset] -o archivo

# Wordlist numerica 8 digitos
crunch 8 8 0123456789 -o numeric8.txt

# Alfanumerica minuscula 6-8 chars
crunch 6 8 abcdefghijklmnopqrstuvwxyz0123456789 -o alphanum.txt

# Con patron especifico (@ = cualquier, % = numero, ^ = especial)
crunch 10 10 -t empresa%%%% -o empresa_nums.txt

# Palabras en la wordlist como prefijo
crunch 10 10 -t @@@@2024@@ -o con_patron.txt

# Con patron: mes+año comunes
crunch 8 8 -t %%%%%@%% -o fechas.txt

# Ver progreso sin guardar (piped a hashcat)
crunch 8 8 0123456789 | hashcat -m 22000 hash.hc22000 --stdin
```

## Estimacion de Tamaño
```
8 digitos:    100,000,000 lineas (~800MB)
6 alfanum:    2,176,782,336 lineas (~19GB)
→ Usar mascaras hashcat (-a 3) en lugar de generar archivos grandes
```
