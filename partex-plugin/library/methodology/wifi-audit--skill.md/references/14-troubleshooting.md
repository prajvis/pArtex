# 14 — Troubleshooting: Problemas Comunes y Soluciones

## Monitor Mode no Funciona

### Problema: "Error for wireless request" o interfaz no cambia a Monitor

```bash
# 1. Matar procesos interferentes (causa #1)
airmon-ng check kill
# O manualmente:
systemctl stop NetworkManager wpa_supplicant avahi-daemon

# 2. Verificar que el driver soporta monitor mode
iw list | grep -A 10 "Supported interface modes"
# Debe incluir: * monitor
# Si NO aparece: el driver o chipset no soporta monitor mode

# 3. Activar manualmente (alternativa a airmon-ng)
ip link set wlan0 down
iw dev wlan0 set type monitor
ip link set wlan0 up

# 4. Verificar
iwconfig wlan0    # debe mostrar Mode:Monitor
```

### Problema: El adaptador aparece como wlan1 o wlan2

```bash
# Listar interfaces
iw dev
# Si tu adaptador USB es wlan1:
airmon-ng start wlan1    # usar la interfaz correcta
```

### Problema: Monitor mode se desactiva solo

```bash
# NetworkManager sigue corriendo y resetea la interfaz
# Solucion permanente durante la auditoria:
systemctl stop NetworkManager
# O excluir la interfaz:
echo -e "[keyfile]\nunmanaged-devices=interface-name:wlan0" \
  > /etc/NetworkManager/conf.d/unmanaged.conf
systemctl restart NetworkManager
```

---

## Inyeccion no Funciona

### Problema: aireplay-ng --test falla

```bash
# 1. Verificar con test de inyeccion
aireplay-ng --test wlan0mon

# 2. Si falla: verificar driver
ethtool -i wlan0 | grep driver
# Drivers in-kernel (mt76, ath9k_htc, rt2800usb) → deberian funcionar
# Drivers vendor/propietarios → NO soportan inyeccion

# 3. Si RTL8812AU con driver rtw88 in-kernel:
# rtw88 soporta inyeccion PERO NO active monitor mode
# Algunas formas de inyeccion pueden fallar
# Opcion: usar driver externo aircrack-ng/rtl8812au
```

### Problema: Deauth no funciona (clientes no se desconectan)

```
Causas posibles:
1. MFP/PMF activo → ver references/13-wpa3-mfp.md § Bypass MFP
2. WIDS/WIPS bloquea deauths → espaciar deauths (aireplay-ng -0 1 con delay)
3. Canal incorrecto → verificar con airodump-ng que estas en el canal correcto
4. Distancia → acercarse al AP/cliente
5. Banda incorrecta → cliente puede estar en 5 GHz y tu en 2.4 GHz
```

---

## hcxdumptool: Problemas Comunes

### No captura PMKID (0 hashes)

```bash
# 1. No todos los APs son vulnerables a PMKID
# PMKID requiere que el AP tenga 802.11r (roaming) habilitado
# Si no tiene 802.11r, no genera PMKID → usar handshake clasico

# 2. Verificar que la captura tenga datos
hcxpcapngtool -o /tmp/hash.hc22000 /tmp/dump.pcapng
wc -l /tmp/hash.hc22000
# 0 lineas = no se capturo PMKID → cambiar a handshake

# 3. Filtros pueden descartar frames utiles
# Si usas --filterlist, frames relevantes pueden ser filtrados
# Intentar sin filtros primero
```

### Error: "interface snot snot snot running" o similar

```bash
# hcxdumptool gestiona la interfaz internamente
# NO poner la interfaz en monitor mode manualmente antes
# NO usar airmon-ng antes de hcxdumptool

# Correcto:
systemctl stop NetworkManager wpa_supplicant
hcxdumptool -i wlan0 -w /tmp/dump.pcapng --enable_status=1
# hcxdumptool pone la interfaz en monitor mode automaticamente
```

### Cambio de sintaxis v6.3.0+

```bash
# ANTES de v6.3.0:
hcxdumptool -i wlan0mon -o /tmp/dump.pcapng

# DESPUES de v6.3.0 (mayo 2023):
hcxdumptool -i wlan0 -w /tmp/dump.pcapng
# Cambio: -o → -w, y no requiere mon mode previo
```

---

## wash no Detecta WPS

```bash
# 1. Errores FCS (causa comun)
wash -i wlan0mon --ignore-fcs    # siempre usar esta opcion

# 2. Verificar ambas bandas
wash -i wlan0mon --ignore-fcs -2    # 2.4 GHz
wash -i wlan0mon --ignore-fcs -5    # 5 GHz

# 3. Algunos APs ocultan WPS de las respuestas
# Alternativa con tshark:
tshark -i wlan0mon \
  -Y "wlan.fc.type_subtype == 0x08 && wps.wifi_protected_setup_state" \
  -T fields -e wlan.bssid -e wlan.ssid -e wps.version
```

---

## Driver RTL8812AU: Problemas Especificos

### Kernel 6.14+ con rtw88 in-kernel

```bash
# El driver in-kernel rtw88 funciona para monitor mode e inyeccion
# PERO no soporta active monitor mode ni VIF (virtual interfaces)
# Si necesitas active monitor mode → instalar driver externo

# Verificar driver actual:
ethtool -i wlan0 | grep driver
# rtw_8812au = driver in-kernel rtw88
# 88XXau = driver externo aircrack-ng
```

### Compilacion falla del driver externo

```bash
# Error comun: headers no coinciden con kernel
apt install -y linux-headers-$(uname -r) build-essential dkms

# Error: "modpost: GPL-incompatible module"
# En kernels 6.x+ puede haber problemas de licencia
# Usar rama actualizada:
git clone https://github.com/aircrack-ng/rtl8812au --depth=1
cd rtl8812au
# Si falla: probar morrownr
git clone https://github.com/morrownr/8812au-20210820 --depth=1
```

---

## Hashcat: Problemas de Crackeo

### Error: "No hashes loaded"

```bash
# Formato incorrecto del hash
# Verificar conversion:
hcxpcapngtool -o /tmp/hash.hc22000 /tmp/captura.pcapng
# Debe generar formato hc22000 (modo 22000)
# Si el archivo esta vacio: no se capturo handshake/PMKID valido
```

### Rendimiento muy bajo

```bash
# Verificar que usa GPU
hashcat -m 22000 hash.hc22000 -b    # benchmark

# Si solo muestra "Device #1 CPU":
# Instalar drivers GPU:
# NVIDIA: apt install -y nvidia-driver nvidia-cuda-toolkit
# AMD: instalar ROCm

# Benchmarks verificados modo 22000 (WPA-PBKDF2-PMKID+EAPOL):
# RTX 3060:  ~420 kH/s
# RTX 3070:  ~550 kH/s
# RTX 3080:  ~820 kH/s
# RTX 3090:  ~1,100 kH/s
# RTX 4080:  ~1,800 kH/s
# RTX 4090:  ~2,600 kH/s
# CPU (i7):  ~10-15 kH/s (100x+ mas lento que GPU)
# Fuente: Chick3nman benchmarks (GitHub)
```

### Estimacion de Tiempo de Crackeo

```
Password 8 chars solo digitos (10^8 = 100M):
  RTX 3060 (~420 kH/s): ~4 minutos
  RTX 4090 (~2600 kH/s): ~38 segundos

Password 8 chars minusculas (26^8 = 208B):
  RTX 3060: ~5.7 dias
  RTX 4090: ~22 horas

Password 8 chars lower+digits (36^8 = 2.8T):
  RTX 3060: ~78 dias
  RTX 4090: ~12.5 dias

Password 8 chars full alphanumeric (62^8 = 218T):
  RTX 3060: ~16 años (no viable)
  RTX 4090: ~2.7 años (no viable)

Rockyou.txt (14.3M) + best64.rule (~914M combos):
  RTX 3060: ~36 minutos
  RTX 4090: ~6 minutos
```

### Cuando Parar el Crackeo (ROI)

```
1. Defaults ISP (segundos) — siempre intentar
2. Top 100 WiFi passwords (segundos) — siempre
3. Rockyou + best64 (minutos) — siempre
4. 8 digitos brute force (minutos) — siempre
5. Seclists WiFi + rules (horas) — si hay tiempo
6. 10 digitos brute force (horas) — depende del engagement
7. Full charset 8+ chars → NO viable sin cluster GPU
   → Documentar como "Password resistente a diccionario"
```

---

## eaphammer: Problemas Conocidos

### Bug: EOFError al ejecutar sin terminal interactivo

```bash
# eaphammer llama input() que falla sin stdin
# Error: EOFError: EOF when reading a line
# Fix: Parchear eaphammer reemplazando input() con time.sleep()
sed -i "s/input('.*Press enter.*')/import time; time.sleep(999999)/" /path/to/eaphammer
```

### AP pasa de ENABLED a DISABLED inmediatamente

```bash
# Causa: Problema con certificados (fullchain.pem faltante o invalido)
# Fix: Crear fullchain.pem manualmente:
cat server.crt server.key ca.crt > /path/to/eaphammer/certs/active/fullchain.pem

# Alternativa: Usar hostapd-mana directamente en vez de eaphammer
# hostapd-mana es mas fiable para ataques Enterprise
```

### Recomendacion General

```
eaphammer tiene multiples bugs cuando se ejecuta de forma no interactiva.
Para automatizacion o uso via SSH, preferir:
  - hostapd-mana (mas flexible, soporta GTC + relay)
  - berate_ap (wrapper de hostapd-mana para rogue AP)
```

---

## EAP Relay (berate_ap + wpa_sycophant): Troubleshooting

### SYCOPHANT_STATE queda en "I" (nunca inicia relay)

```
Causa 1: berate_ap sin --wpa-sycophant
  → Verificar config: grep enable_sycophant hostapd.conf
  → Debe contener: enable_sycophant=1

Causa 2: --mana-eapsuccess cortocircuita relay
  → NUNCA combinar --mana-eapsuccess con --wpa-sycophant

Causa 3: Ningun cliente conecta al rogue AP
  → Verificar deauth funciona: aireplay-ng con ACKs > 0
  → Verificar AP activo: debe mostrar "AP-ENABLED"
  → Verificar cliente no tiene MFP/802.11w (inmune a deauth)
```

### "Authentication timed out" en wpa_sycophant

```
Causa: Deauth continuo (-0 0) interfiere con conexion sycophant → AP real
  Fix: Usar BURSTS (-0 5) no continuo (-0 0)
       Detener deauth despues de que victima conecte al rogue

Causa: Latencia excesiva en el relay (timeout del AP real)
  Fix: Asegurar que sycophant esta listo ANTES de que victima conecte
       Reducir carga en la maquina (menos procesos simultaneos)
```

### berate_ap: "dnsmasq: Address already in use"

```bash
# Causa: instancia previa de dnsmasq o berate_ap
sudo pkill -9 dnsmasq
sudo rm -rf /tmp/create_ap.wlan*.conf.*
sudo ip link delete apN 2>/dev/null  # N = numero de interfaz virtual
# O usar --no-dnsmasq si no necesitas DHCP en el rogue
```

### berate_ap: virtual AP MAC cambia en cada ejecucion

```
Las interfaces virtuales (ap0, ap1, ap2...) tienen MACs incrementales.
Actualizar bssid_blacklist en sycophant.conf cada vez:
  → Verificar MAC en output: "hwaddr 02:00:00:00:01:XX"
  → Actualizar: bssid_blacklist=02:00:00:00:01:XX
```

---

## Conectividad Post-Acceso

### No obtengo IP despues de conectar

```bash
# 1. Restaurar interfaz a managed mode
airmon-ng stop wlan0mon
# o
ip link set wlan0 down
iw dev wlan0 set type managed
ip link set wlan0 up

# 2. Conectar a la red
wpa_supplicant -i wlan0 -c <(wpa_passphrase "SSID" "PASSWORD") -B

# 3. Obtener IP
dhclient wlan0
# o
dhcpcd wlan0

# 4. Verificar
ip addr show wlan0
ping -c 3 8.8.8.8
```

### NetworkManager no restaura WiFi despues de la auditoria

```bash
# 1. Detener modo monitor
airmon-ng stop wlan0mon

# 2. Reiniciar NetworkManager
systemctl restart NetworkManager

# 3. Si persiste:
rfkill unblock wifi
nmcli radio wifi on
nmcli device wifi rescan
```

---

## Resumen Rapido de Errores

| Sintoma | Causa probable | Solucion |
|---------|---------------|----------|
| Monitor mode falla | NetworkManager activo | `airmon-ng check kill` |
| Inyeccion falla | Driver sin soporte | Verificar con `aireplay-ng --test` |
| Deauth sin efecto | MFP/PMF activo | PMKID clientless o CSA |
| hcxdumptool 0 hashes | AP sin 802.11r | Usar handshake clasico |
| wash vacio | Errores FCS | `--ignore-fcs` |
| hashcat lento | Usando CPU | Instalar drivers GPU |
| Sin IP post-acceso | Interfaz en monitor | Restaurar managed + dhclient |
| hostapd-wpe + GTC falla | No soporta GTC/PEAP | Usar hostapd-mana con mana_wpe=1 |
| Relay SYCOPHANT_STATE="I" | enable_sycophant falta | Usar `--wpa-sycophant`, NO `--mana-eapsuccess` |
| Relay auth timeout | Deauth interfiere sycophant | Deauth bursts (-0 5), no continuo (-0 0) |
| eaphammer EOFError | input() sin terminal | Parchear con time.sleep() o usar hostapd-mana |
| eaphammer AP DISABLED | Cert fullchain.pem falta | Crear fullchain.pem o usar hostapd-mana |
