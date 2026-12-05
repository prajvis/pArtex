# 00 — Fundamentos y Marco Legal

## Que es una Auditoria WiFi Ofensiva

Evaluacion sistematica de infraestructura 802.11 desde la perspectiva de un atacante real,
con el objetivo de identificar vulnerabilidades antes de que actores maliciosos lo hagan.

Incluye: captura de handshakes/PMKID, explotacion de WPS, simulacion de Evil Twin, y
verificacion de controles de deteccion (WIDS/WIPS).

---

## Tipos de Auditoria

| Dimension | Variante | Info inicial |
|-----------|---------|-------------|
| **Conocimiento** | Black Box | Solo ubicacion fisica |
| | Grey Box | SSIDs conocidos, rangos IP |
| | White Box | Credenciales, topologia, planos |
| **Metodologia** | Manual | Punto en el tiempo, herramientas CLI |
| | Automatizada | WIDS/WIPS — monitoreo continuo |
| | Hibrida | Optima segun SANS + Happiest Minds |
| **Alcance** | Solo reconocimiento | Pasivo, sin transmision |
| | Auditoria configuracion | Sin ataques activos |
| | Pentest completo | Deauth, WPS, Evil Twin autorizado |
| | Red Team WiFi | Acceso → movimiento lateral → exfiltracion |

---

## Conceptos 802.11 Esenciales

| Termino | Definicion |
|---------|-----------|
| SSID | Nombre logico de la red WiFi |
| BSSID | MAC fisica del Access Point |
| ESSID | SSID en redes con multiples APs |
| PMK | Pairwise Master Key — derivada del PSK |
| PTK | Pairwise Transient Key — clave de sesion unica |
| GTK | Group Temporal Key — trafico broadcast |
| PMKID | PMK Identifier: `HMAC-SHA1-128(PMK, "PMK Name" \|\| AP_MAC \|\| STA_MAC)` |
| WPS | WiFi Protected Setup — vulnerable |
| MFP / 802.11w | Management Frame Protection |
| SAE | Simultaneous Auth of Equals — handshake WPA3 |

### Protocolos de seguridad

| Protocolo | Ano | Estado | Vulnerabilidad |
|-----------|-----|--------|---------------|
| WEP | 1997 | ROTO | RC4 + IVs predecibles; crack < 5 min |
| WPA-TKIP | 2003 | OBSOLETO | TKIP depreciado |
| WPA2-PSK | 2004 | Dominante | Vulnerable a diccionario offline |
| WPA2-Enterprise | 2004 | Seguro* | Inseguro si EAP debil o sin cert |
| WPA3-SAE | 2018 | Recomendado | Dragonblood (parcheado) |
| WPA3-Enterprise | 2018 | Maximo | 192-bit GCMP |

---

## Marco Legal — Paises Clave

> **CRITICO:** Cualquier prueba sin autorizacion escrita es delito penal.

| Pais | Ley | Articulo |
|------|-----|---------|
| Peru | Ley 30096 (Delitos Informaticos) | Art. 2, 3 |
| Mexico | Codigo Penal Federal | Art. 211 bis 1-7 |
| Colombia | Ley 1273/2009 | Art. 269A |
| Espana | CP Ley Organica 10/1995 | Art. 197 bis, 264 |
| Chile | Ley 19.223 | Art. 2 |
| Argentina | Ley 26.388 | Mod. CP |
| EEUU | CFAA | 18 U.S.C. § 1030 |
| UE | Directiva NIS2 (2022/2555) | Infraestructuras criticas |

---

## Documento de Autorizacion — Campos Minimos

```
AUTORIZACION DE AUDITORIA WIFI

Cliente: ___________________________________
Auditor: ___________________________________
Periodo: [inicio] → [fin]

ALCANCE:
  SSIDs autorizados:   ____________________
  BSSIDs autorizados:  ____________________
  Area geografica:     ____________________
  IPs post-acceso:     ____________________

TECNICAS PERMITIDAS:
  [ ] Escaneo pasivo              [ ] Captura handshakes
  [ ] Deauthentication            [ ] Ataque WPS
  [ ] Evil Twin / Rogue AP        [ ] Post-explotacion
  [ ] Denegacion de servicio      [ ] Rogue RADIUS

RESTRICCIONES:
  Horario: ______   Sistemas excluidos: ______
  Contacto emergencia: ___________________

FIRMAS:
  Cliente: __________ Fecha: __________
  Auditor: __________ Fecha: __________
```

---

## Reglas de Engagement (RoE)

1. **Portar siempre** la autorizacion firmada durante la auditoria
2. **Detener inmediatamente** si hay impacto no previsto en servicios criticos
3. **No registrar** datos personales de empleados (GDPR / privacidad)
4. **Comunicar** hallazgos criticos al cliente el mismo dia (verbal)
5. **Cifrar** todos los archivos de captura durante el transporte
6. **Eliminar** capturas con datos sensibles tras entrega del informe
7. **Documentar** timestamp exacto de inicio/fin de cada tecnica activa

---

## Certificaciones Relevantes

| Cert | Entidad | Enfoque |
|------|---------|---------|
| OSWP | Offensive Security | WiFi pentesting practico — MUY recomendado |
| CWSP | CWNP | WiFi security enterprise |
| GAWN | SANS/GIAC | Wireless assessment enterprise |
| CEH | EC-Council | General, incluye modulo WiFi |
