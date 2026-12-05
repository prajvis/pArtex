# 12 — Guia de Seleccion de Adaptadores WiFi para Pentesting

## Arbol de Decision Rapido

```
¿Que necesitas?
├── Solo practicar / aprender (2.4 GHz)
│   └── Alfa AWUS036NHA (AR9271) ~$30
│       o TP-Link TL-WN722N v1 (AR9271) ~$15
│
├── Pentesting profesional (2.4 + 5 GHz)
│   ├── MEJOR OPCION: Alfa AWUS036ACM (MT7612U) ~$47
│   │   Driver in-kernel mt76, plug and play, active monitor mode
│   ├── Alternativa compacta: Alfa AWUS036ACHM (MT7610U) ~$40
│   │   Driver in-kernel mt76, excelente sensibilidad
│   └── Si ya tienes: Alfa AWUS036ACH (RTL8812AU) ~$65
│       Kernel 6.14+: rtw88 in-kernel | Anterior: driver externo
│
├── WiFi 6E (2.4 + 5 + 6 GHz)
│   ├── Alfa AWUS036AXML (MT7921AU) ~$55 — con antenas externas
│   └── Alfa AWUS036AXM (MT7921AU) ~$33 — compacto
│       Limitacion: active monitor mode inestable en algunos escenarios
│
└── Maximo rango / potencia TX
    └── Alfa AWUS1900 (RTL8814AU) ~$80
        Kernel 6.15+: rtw88 | Anterior: driver externo
```

---

## Tabla Comparativa de Chipsets

| Chipset | Banda | WiFi | Driver Linux | Kernel | Mon | Inj | Active Mon |
|---------|-------|------|-------------|--------|-----|-----|-----------|
| Atheros AR9271 | 2.4 | n | ath9k_htc | 2.6+ | Si | Si | Si |
| Ralink RT3070 | 2.4 | n | rt2800usb | 2.6+ | Si | Si | Si |
| Ralink RT5370 | 2.4 | n | rt2800usb | 2.6+ | Si | Si | Si |
| MediaTek MT7610U | 2.4+5 | ac | mt76 | 4.19+ | Si | Si | Si |
| MediaTek MT7612U | 2.4+5 | ac | mt76 | 4.19+ | Si | Si | Si |
| Realtek RTL8812AU | 2.4+5 | ac | rtw88 | 6.14+ | Si | Si | No |
| Realtek RTL8814AU | 2.4+5 | ac | rtw88 | 6.15+ | Si | Si | No |
| MediaTek MT7921AU | 2.4+5+6 | ax | mt7921u | 5.18+ | Si | Si | Inestable |

**Mon** = Monitor mode | **Inj** = Packet injection | **Active Mon** = Active monitor mode (transmit while monitoring)

---

## Tier 1 — Recomendados para Pentesting Profesional

### Alfa AWUS036ACM (MT7612U) — RECOMENDACION PRINCIPAL

- **Chipset:** MediaTek MT7612U
- **Bandas:** 2.4 GHz + 5 GHz (AC1200: 300 + 867 Mbps)
- **Driver:** mt76 (in-kernel desde Linux 4.19)
- **Monitor/Injection/Active Monitor:** Si / Si / Si
- **Precio:** ~$47 USD
- **Por que elegir este:**
  - Driver in-kernel estable: plug and play en Kali, Parrot, Ubuntu
  - No se rompe con actualizaciones de kernel
  - Soporta active monitor mode (transmitir mientras monitorea)
  - Antena externa RP-SMA de alta sensibilidad
  - Puntuacion mas alta en tests de morrownr/USB-WiFi (25/25)

### Alfa AWUS036ACHM (MT7610U) — MEJOR RELACION CALIDAD/PRECIO

- **Chipset:** MediaTek MT7610U
- **Bandas:** 2.4 GHz + 5 GHz (AC600: 150 + 433 Mbps)
- **Driver:** mt76 (in-kernel)
- **Monitor/Injection/Active Monitor:** Si / Si / Si
- **Precio:** ~$40 USD
- **Por que elegir este:**
  - In-kernel, compacto, muy portatil
  - Lab401 reporta 5x mas sensibilidad que adaptadores estandar
  - 24/25 puntos en tests de morrownr
  - Ideal como segundo adaptador (Evil Twin requiere 2)

### Alfa AWUS036AXML (MT7921AU) — WiFi 6E

- **Chipset:** MediaTek MT7921AU
- **Bandas:** 2.4 + 5 + 6 GHz (AXE3000, hasta 3 Gbps combinado)
- **Driver:** mt7921u (in-kernel desde 5.18)
- **Monitor/Injection/Active Monitor:** Si / Si / Inestable
- **Conexion:** USB 3.0 (cable USB-C con adaptador USB-A incluido)
- **Precio:** ~$55 USD
- **Por que elegir este:**
  - Unico adaptador USB con soporte real de 6 GHz para pentesting
  - Dos antenas desmontables RP-SMA
  - Necesario para auditar redes WiFi 6E
- **Limitaciones:**
  - Active monitor mode puede crashear el driver mt7921u
  - Ataques PMKID con hcxdumptool pueden fallar en 6 GHz
  - Ecosistema de herramientas para 6 GHz aun madurando

---

## Tier 2 — Probados y Confiables

### Alfa AWUS036ACH (RTL8812AU)

- **Chipset:** Realtek RTL8812AU
- **Bandas:** 2.4 + 5 GHz (AC1200)
- **Driver:** rtw88 (in-kernel desde 6.14) o rtl8812au (out-of-kernel)
- **Precio:** ~$65 USD
- **Estado del driver:**
  - Kernel 6.14+: rtw88 in-kernel. Monitor mode y injection SI. Active monitor NO.
  - Kernel anterior: requiere compilar driver externo (aircrack-ng/rtl8812au)
- **Nota:** Historicamente el mas popular para pentesting. Muchos tutoriales lo usan como referencia.

### Alfa AWUS036NHA (AR9271) — CLASICO 2.4 GHz

- **Chipset:** Atheros AR9271
- **Bandas:** Solo 2.4 GHz (150 Mbps, 802.11n)
- **Driver:** ath9k_htc (in-kernel desde siempre)
- **Precio:** ~$30 USD
- **Por que:** El mas estable y probado para pentesting. Funciona en cualquier distro Linux sin configuracion.
- **Limitacion:** Solo 2.4 GHz. No sirve para redes 5 GHz.

---

## Tier 3 — Opciones Economicas

| Adaptador | Chipset | Banda | Driver | Precio | Nota |
|-----------|---------|-------|--------|--------|------|
| TP-Link TL-WN722N **v1** | AR9271 | 2.4 | ath9k_htc | ~$15 | SOLO version 1. v2/v3 NO funcionan |
| Panda PAU09 N600 | RT5572 | 2.4+5 | rt2800usb | ~$25 | Dual-band economico |
| Alfa AWUS036AXM | MT7921AU | 2.4+5+6 | mt7921u | ~$33 | WiFi 6E compacto, mismas limitaciones que AXML |

---

## Estado de Drivers en el Kernel Linux (2026)

### Drivers in-kernel (recomendados — plug and play)

| Driver | Chipsets | Kernel minimo | Estado |
|--------|----------|---------------|--------|
| ath9k_htc | AR9271 | 2.6+ | Maduro, estable |
| rt2800usb | RT3070, RT5370, RT5572 | 2.6+ | Maduro, estable |
| mt76 | MT7610U, MT7612U | 4.19+ | Estable, recomendado |
| mt7921u | MT7921AU | 5.18+ | Funcional, mejorando |
| rtw88 | RTL8812AU, RTL8821AU | 6.14+ | Nuevo, funcional |
| rtw88 | RTL8814AU | 6.15+ | Muy nuevo |

### Drivers out-of-kernel (solo si kernel < 6.14)

| Repositorio | Chipsets |
|-------------|----------|
| [aircrack-ng/rtl8812au](https://github.com/aircrack-ng/rtl8812au) | RTL8812AU, RTL8821AU |
| [morrownr/8812au-20210820](https://github.com/morrownr/8812au-20210820) | RTL8812AU |

```bash
# Instalar driver out-of-kernel RTL8812AU
apt install -y dkms linux-headers-$(uname -r) build-essential
git clone https://github.com/aircrack-ng/rtl8812au /tmp/rtl8812au
cd /tmp/rtl8812au && make dkms_install

# Verificar
iw list | grep -A 5 "Supported interface modes"   # debe incluir: * monitor
aireplay-ng --test wlan0                           # test inyeccion
```

---

## Verificar Compatibilidad de un Adaptador

```bash
# 1. Identificar chipset
lsusb | grep -i wireless
# o
iw list | head -20

# 2. Verificar monitor mode
iw list | grep -A 10 "Supported interface modes"
# Debe incluir: * monitor

# 3. Test de inyeccion
airmon-ng start wlan0
aireplay-ng --test wlan0mon
# Debe mostrar: Injection is working!

# 4. Verificar driver en uso
ethtool -i wlan0 | grep driver
```

---

## Donde Comprar

| Tienda | Region | URL |
|--------|--------|-----|
| Amazon | Global | amazon.com |
| Rokland | EEUU (distribuidor Alfa oficial) | store.rokland.com |
| Lab401 | Europa (especializado pentesting) | lab401.com |
| Getic | Europa | getic.com |
| zSecurity | Global | zsecurity.org |

---

## Notas Importantes

1. **Priorizar drivers in-kernel (mt76, ath9k_htc)** sobre drivers externos. Son mas estables y no se rompen con actualizaciones de kernel.
2. **MediaTek domina el futuro** del pentesting WiFi: mejor soporte in-kernel y unicos con chipsets USB WiFi 6E funcionales.
3. **Los fabricantes cambian chipsets entre versiones** del mismo modelo. Ejemplo: TP-Link TL-WN722N v1 (AR9271) funciona, v2/v3 (Realtek) no. Siempre verificar chipset antes de comprar.
4. **Para Evil Twin necesitas 2 interfaces WiFi.** Un adaptador para deauth + otro para el AP falso. Planificar al comprar.
5. **Intel AX200/AX210** soportan monitor mode en Linux pero NO packet injection confiable. No sirven para pentesting activo.

## Recursos

- [morrownr/USB-WiFi](https://github.com/morrownr/USB-WiFi) — Recurso definitivo para compatibilidad adaptadores WiFi USB en Linux
- [morrownr - Recommended Adapters for Kali Linux](https://github.com/morrownr/USB-WiFi/blob/main/home/Recommended_Adapters_for_Kali_Linux.md)
- [Aircrack-ng Compatibility Drivers](https://www.aircrack-ng.org/doku.php?id=compatibility_drivers)
- [Airgeddon Cards and Chipsets](https://github.com/v1s1t0r1sh3r3/airgeddon/wiki/Cards-and-Chipsets)
- [TheXero WiFi Adapters 2025](https://www.thexero.co.uk/wifi/WiFiAdapters2025)
