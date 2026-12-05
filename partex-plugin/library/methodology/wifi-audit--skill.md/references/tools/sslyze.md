# sslyze — Analisis SSL/TLS de Portales Cautivos

```bash
# Analisis basico
sslyze [IP_PORTAL]:443

# Analisis completo
sslyze --regular [IP_PORTAL]:443

# Verificar versiones TLS inseguras
sslyze --sslv2 --sslv3 --tlsv1 [IP_PORTAL]:443

# Output JSON para informe
sslyze --json_out portal_ssl.json [IP_PORTAL]:443
```

## Que buscar en portales cautivos
```
✗ SSL 2.0 / SSL 3.0 activos → CRITICO
✗ TLS 1.0 / 1.1 activos → MEDIO
✗ Certificado autofirmado o expirado → permite MITM
✗ BEAST/CRIME/POODLE vulnerables → MEDIO
✓ TLS 1.2+ minimo
✓ Certificado valido de CA reconocida
✓ HSTS habilitado
```
