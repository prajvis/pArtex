# 01 — Metodologias y Estandares

## OWISAM — Open Wireless Security Assessment Methodology

Creada por Tarlogic (RootedCon 2013). Estandar de facto para auditorias WiFi.
**64 controles** en 10 categorias. Licencia Creative Commons.

### OWISAM Top 10

| ID | Riesgo | Severidad |
|----|--------|-----------|
| TR-001 | Red WiFi abierta | CRITICO |
| TR-002 | Cifrado WEP activo | CRITICO |
| TR-003 | Algoritmo de clave inseguro (ISP/dispositivo) | CRITICO |
| TR-004 | Clave WPA/WPA2 basada en diccionario | ALTO |
| TR-005 | EAP inseguro (LEAP, EAP-MD5, PEAP sin cert) | ALTO |
| TR-006 | WPS PIN activo | ALTO |
| TR-007 | AP no autorizado (Rogue AP / Shadow IT) | CRITICO |
| TR-008 | Portal cautivo inseguro | MEDIO |
| TR-009 | Cliente conectando a red insegura (KARMA) | MEDIO |
| TR-010 | Cobertura WiFi excesiva | MEDIO |

### Categorias de controles OWISAM

| Codigo | Categoria |
|--------|-----------|
| OWISAM-DI | Discovery — descubrimiento de dispositivos |
| OWISAM-FP | Fingerprinting — identificacion de dispositivos |
| OWISAM-AC | Access Control — control de acceso |
| OWISAM-EV | Encryption Verification |
| OWISAM-AT | Authentication Testing |
| OWISAM-CT | Client Testing |
| OWISAM-HT | Hotspot Testing |
| OWISAM-CP | Compliance |

---

## SANS Enterprise Wireless Audit Checklist

Cubre: configuracion de APs, autenticacion 802.1X/RADIUS, politicas organizacionales,
monitoreo continuo y respuesta a incidentes.

URL: `sans.org/score/checklists/EnterpriseWirelessNetworkAudit.pdf`

---

## PTES — Penetration Testing Execution Standard

Adaptado a WiFi:

```
1. Pre-engagement       → Alcance, autorizacion, RoE
2. Intelligence Gather  → Reconocimiento pasivo/activo
3. Threat Modeling      → Vectores de ataque relevantes
4. Vuln Analysis        → Debilidades en infraestructura
5. Exploitation         → Explotacion controlada autorizada
6. Post-Exploitation    → Movimiento lateral, persistencia
7. Reporting            → Informe tecnico y ejecutivo
```

---

## Flujo de Trabajo Completo

```
FASE 0: PRE-ENGAGEMENT
  ├── Firma autorizacion y RoE
  ├── Definicion alcance (SSIDs, BSSIDs, area)
  └── Preparacion toolkit

FASE 1: RECONOCIMIENTO PASIVO
  ├── Escaneo 2.4 + 5 GHz (airodump-ng + Kismet)
  ├── Captura probe requests
  ├── Identificacion SSIDs ocultos
  └── Wardriving / mapeo cobertura

FASE 2: ENUMERACION
  ├── Inventario completo de APs
  ├── Deteccion WPS (wash)
  ├── Fingerprinting fabricantes (OUI)
  ├── Identificacion metodos EAP
  └── Medicion cobertura exterior

FASE 3: ANALISIS DE VULNERABILIDADES
  ├── Clasificacion OWISAM Top 10
  ├── Captura handshakes/PMKID para analisis
  └── Priorizar segun severidad + facilidad

FASE 4: EXPLOTACION (scope autorizado)
  ├── WEP → ARP replay
  ├── WPS → Pixie Dust → PIN BF
  ├── WPA2 → PMKID/handshake + crackeo
  ├── Evil Twin / Rogue AP
  └── Rogue RADIUS (Enterprise)

FASE 5: POST-EXPLOTACION
  ├── nmap interno
  ├── Demostrar impacto
  └── Documentar evidencias

FASE 6: REPORTE
  ├── Resumen ejecutivo
  ├── Hallazgos con CVSS/CWSS
  ├── Evidencias
  └── Remediaciones priorizadas
```

---

## Arbol de Decision — Metodologia a Aplicar

```
¿Entorno?
├── PYME / domestico
│   └── OWISAM Top 10 + SANS basico
├── Enterprise con RADIUS/802.1X
│   └── OWISAM 64 controles + SANS Enterprise
├── Cumplimiento (PCI-DSS, HIPAA)
│   └── OWISAM + OSSTMM RAV + estandar regulatorio
└── Red Team completo
    └── PTES + OWISAM + TTPs reales
```
