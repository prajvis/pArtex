# 10 — Airgeddon: Suite Principal

## Que es

Script bash interactivo multi-herramienta. Integra todos los ataques WiFi en menus guiados.
Ideal para auditorias rapidas o cuando se prefiere UI sobre CLI manual.

- Repo: github.com/v1s1t0r1sh3r3/airgeddon
- Internamente usa: aircrack-ng, hcxdumptool, hashcat, reaver, bully, hostapd, bettercap

```bash
# Instalar
git clone https://github.com/v1s1t0r1sh3r3/airgeddon /opt/airgeddon
sudo bash /opt/airgeddon/airgeddon.sh   # instala dependencias al primer inicio

# Alias
echo 'alias airgeddon="sudo bash /opt/airgeddon/airgeddon.sh"' >> ~/.bashrc
```

---

## Menu Principal

```
1.  Select interface
2.  Put interface in monitor mode
3.  Restore interface to managed mode
4.  DoS attacks menu
5.  Handshake/PMKID capture menu
6.  Offline WPA/WPA2 decrypt menu
7.  Evil Twin attacks menu
8.  WPS attacks menu
9.  WEP attacks menu
10. Enterprise attacks menu
0.  Exit
```

---

## Modulos Clave

### Modulo 5 — Handshake/PMKID

```
5.1 Capture handshake   → airodump + deauth opcional automatico
5.2 Capture PMKID       → hcxdumptool + conversion automatica

Flujo recomendado:
  Intentar 5.2 (PMKID) primero — clientless, mas silencioso
  Si vacio: usar 5.1 (handshake con deauth)
```

### Modulo 6 — Crackeo Offline

```
6.1/6.2  Diccionario vs handshake/PMKID
6.3/6.4  Fuerza bruta/mascara vs handshake/PMKID
6.5/6.6  Reglas vs handshake/PMKID

→ Si GPU disponible: usa hashcat automaticamente
→ Si solo CPU: usa aircrack-ng
```

### Modulo 7 — Evil Twin (el mas completo)

```
7.1 Evil Twin basico
7.2 Evil Twin + sniffing
7.3 Evil Twin + captive portal ← MAS USADO EN DEMOS
7.4 WPA Evil Twin + captura handshake
7.5 WPA Evil Twin + captive portal (karma)

Flujo 7.3 (captive portal):
  1. AP falso con mismo SSID
  2. Deauth masivo del AP legitimo
  3. Cliente conecta al AP falso
  4. Portal cautivo solicita contraseña WiFi
  5. Si correcta: la captura y la muestra
  NOTA ETICA: Solo documentar que el ataque funciona.
              NO extraer contraseñas reales sin consentimiento.
```

### Modulo 8 — WPS

```
8.2 / 8.6  Pixie Dust (reaver / bully)  ← INTENTAR PRIMERO
8.4 / 8.8  Known PINs database
8.1 / 8.5  Custom PIN / brute force

Estrategia:
  1. Pixie Dust → puede ser instantaneo
  2. PINs conocidos (base de datos)
  3. Brute force con delay anti-lockout
```

### Modulo 10 — Enterprise (EAP)

```
10.1 RADIUS impersonation (hostapd-wpe)
10.2 PEAP/MSCHAPv2 captive portal

→ Si cliente conecta SIN advertencia de cert invalido = CRITICO (TR-005)
→ Hash MSCHAPv2 capturado → crackear con: hashcat -m 5600
```

---

## Workflow Tipico con Airgeddon

```bash
sudo bash /opt/airgeddon/airgeddon.sh

# 1. Select interface → modo monitor (menu 1 y 2)
# 2. Escanear y seleccionar red objetivo
# 3. PMKID (5.2) → si vacio: handshake (5.1)
# 4. Crackeo offline (6)
# 5. Si WPS: Pixie Dust (8.2)
# 6. Si Enterprise: Rogue RADIUS (10.1)
# 7. Si necesitas demo: Evil Twin + portal (7.3)
```

## Equivalencia Airgeddon vs CLI Manual

| Airgeddon | Comando manual |
|-----------|---------------|
| Monitor mode | `airmon-ng start wlan0` |
| PMKID capture | `hcxdumptool -i wlan0mon -o dump.pcapng` |
| Pixie Dust | `reaver -i wlan0mon -b [BSSID] -K 1 -vv` |
| Evil Twin + portal | hostapd + dnsmasq + iptables + portal web |
| Dictionary attack | `hashcat -m 22000 hash.hc22000 rockyou.txt` |
