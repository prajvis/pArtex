# 08 — Checklists Operativos

## Pre-Auditoria

```
[ ] Autorizacion firmada en mano
[ ] Contacto tecnico del cliente disponible
[ ] Ventana de tiempo confirmada
[ ] Adaptador en modo monitor verificado (aireplay-ng --test wlan0)
[ ] Herramientas actualizadas: aircrack, hcxdumptool, hashcat, reaver
[ ] Wordlists preparadas: rockyou, SecLists/WiFi, contextual cliente
[ ] Carpeta de evidencias: /audit/[fecha]/[cliente]/
```

## Fase 1 — Reconocimiento

```
[ ] airmon-ng check kill ejecutado
[ ] airodump-ng corriendo banda abg (minimo 10 min cada banda)
[ ] Captura guardada con timestamp
[ ] Kismet iniciado para deteccion profunda
[ ] Probe requests capturados
[ ] Intento de descubrir SSIDs ocultos
[ ] Wardriving completado: perimetro del edificio
[ ] Potencia señal exterior documentada (dBm)
```

## Fase 2 — Enumeracion

```
Para cada AP:
  [ ] BSSID / SSID / Canal / Banda anotados
  [ ] Cifrado identificado (OPN/WEP/WPA2/WPA3)
  [ ] Autenticacion: PSK o Enterprise
  [ ] WPS verificado (wash)
  [ ] Potencia (dBm) anotada
  [ ] Fabricante identificado (OUI)
  [ ] Autorizado / No autorizado / Por verificar

[ ] wash ejecutado — lista APs con WPS activo
[ ] APs no autorizados vs inventario cliente
[ ] Metodo EAP identificado (si hay Enterprise)
[ ] Cobertura exterior medida en puntos clave
```

## Fase 3 — Analisis OWISAM

```
TR-001 [ ] ¿Alguna red OPN? → capturar trafico como evidencia
TR-002 [ ] ¿Alguna WEP? → intentar crackeo
TR-003 [ ] ¿SSID/BSSID de ISP conocido? → probar algoritmo
TR-004 [ ] PMKID/handshake capturado → crackeo realizado
TR-005 [ ] Tipo EAP identificado → LEAP/MD5 = critico
TR-006 [ ] WPS: Pixie Dust intentado en todos los APs
TR-007 [ ] BSSIDs vs lista blanca → rogue APs detectados
TR-008 [ ] Portal cautivo: HTTP/HTTPS, cert, evasion MAC
TR-009 [ ] Probe requests a redes abiertas = KARMA vuln
TR-010 [ ] Potencia exterior > -80 dBm = cobertura excesiva
```

## Fase 4 — Explotacion

```
[ ] Timestamp de INICIO documentado para cada tecnica
[ ] Solo tecnicas dentro del scope firmado

WEP: [ ] ARP replay → >10k IVs → aircrack-ng → screenshot
WPA2:[ ] PMKID capturado → hash verificado (wc -l > 0)
     [ ] Si falla PMKID: handshake capturado y verificado
     [ ] Crackeo con estrategia progresiva:
         [ ] Defaults ISP → [ ] Top-100 WiFi → [ ] Rockyou+best64
WPS: [ ] Pixie Dust intentado → si falla: PIN BF con delay
Evil Twin: [ ] AP falso levantado → N clientes conectaron en X min
           [ ] NO registrar credenciales reales
[ ] Timestamp de FIN documentado
[ ] Evidencias (screenshots, logs) guardadas
```

## Cierre y Reporte

```
[ ] airmon-ng stop wlan0mon
[ ] systemctl start NetworkManager
[ ] Capturas y evidencias respaldadas y cifradas
[ ] Archivos con datos sensibles cifrados (gpg)
[ ] Notas de campo completadas con timestamps
[ ] Hallazgos criticos comunicados verbalmente al cliente
[ ] Informe final entregado en plazo acordado
```

## Checklist Configuracion Segura (Para Cliente)

```
AP:
[ ] WPS deshabilitado en todos los APs
[ ] Firmware actualizado a version reciente
[ ] WPA3 habilitado (o WPA2/WPA3 transition)
[ ] WEP y WPA-TKIP deshabilitados
[ ] Contraseña WiFi minimo 20 chars alfanumericos+simbolos
[ ] MFP/802.11w = "Required" (WPA3) o "Optional" (WPA2)
[ ] Credenciales admin por defecto cambiadas
[ ] Acceso admin solo desde red cableada

RED:
[ ] VLANs: Corporativa / Invitados / IoT / Gestion
[ ] Red invitados sin acceso a recursos internos
[ ] Inventario de APs actualizado

MONITOREO:
[ ] WIDS/WIPS configurado
[ ] Alertas: deauth masivo, APs nuevos no autorizados
```
