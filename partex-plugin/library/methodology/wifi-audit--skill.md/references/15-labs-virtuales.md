# 15 — Labs Virtuales: Practica sin Hardware

## WiFiChallenge Lab

Laboratorio virtualizado creado por r4ulcl que simula redes WiFi completas usando mac80211_hwsim. Permite practicar pentesting WiFi sin necesidad de adaptador WiFi fisico.

- **Repo:** [github.com/r4ulcl/WiFiChallengeLab-docker](https://github.com/r4ulcl/WiFiChallengeLab-docker)
- **Web:** [lab.wifichallenge.com](https://lab.wifichallenge.com/) (version online)
- **Walkthrough:** [r4ulcl.com/posts/walkthrough-wifichallenge-lab-2.0/](https://r4ulcl.com/posts/walkthrough-wifichallenge-lab-2.0/)
- **Redes simuladas:** OPN, WPA2-PSK, WPA3-SAE, WPA2/WPA3-Enterprise
- **Requisitos minimos:** 4 CPU cores, 4 GB RAM

### Retos Disponibles

| Tipo | Retos |
|------|-------|
| Redes abiertas (OPN) | Captura trafico, portales cautivos |
| WPA2-PSK | Handshake capture + crackeo, PMKID |
| WPA3-SAE | Transition mode downgrade |
| WPS | Pixie Dust, PIN brute force |
| WPA2-Enterprise | EAP fingerprinting, Rogue RADIUS |
| Evil Twin | AP falso, captura credenciales |

### Setup con VM (QEMU/KVM)

```bash
# Descargar VM desde GitHub releases
# Importar en libvirt:
sudo virsh define WiFiChallengeLab.xml
sudo virsh start WiFiChallengeLab

# Obtener IP
sudo virsh domifaddr WiFiChallengeLab

# Conectar por SSH
ssh user@[IP_VM]
# Credenciales: user / user (sudo sin password)
```

### Setup con Docker (dentro de VM)

```bash
# IMPORTANTE: Docker debe correr DENTRO de una VM, no en el host fisico
# Los contenedores requieren privileged: true y network_mode: host

cd WiFiChallengeLab-docker
docker compose up -d

# Verificar interfaces virtuales
iwconfig
# Deberia mostrar wlan0, wlan1, ... wlan6
```

### Interfaces Disponibles

El lab crea 7 interfaces WiFi virtuales (wlan0 a wlan6) via mac80211_hwsim:

```bash
# Listar interfaces disponibles
iw dev

# Las interfaces wlan0-wlan6 son virtuales
# Puedes poner cualquiera en monitor mode:
airmon-ng start wlan0    # → wlan0mon
```

### Si los APs Desaparecen

```bash
# Reiniciar WiFi (script incluido en la VM)
bash /home/user/restartWiFi.sh

# O reinstalar el modulo manualmente:
cd /var/WiFiChallengeLab-docker/APs/mac80211_hwsim/
sudo bash install.sh
```

### Conectar Kali Externa al Lab

Para usar Kali como maquina atacante contra WiFiChallenge Lab:

```bash
# Ambas VMs deben estar en el mismo bridge de red (ej. virbr0)
# Verificar conectividad:
nmap -sn 192.168.122.0/24    # desde Kali

# Nota: WiFiChallenge Lab genera muchos hosts en la red (contenedores Docker)
# Esto es normal
```

---

## mac80211_hwsim — Como Funciona

`mac80211_hwsim` es un modulo del kernel Linux que simula radios 802.11 virtuales. Es la base de WiFiChallenge Lab y otros entornos de test.

### Documentacion oficial

[docs.kernel.org/networking/mac80211_hwsim](https://docs.kernel.org/networking/mac80211_hwsim/mac80211_hwsim.html)

### Crear Interfaces Virtuales Manualmente

```bash
# Cargar modulo con N radios virtuales
sudo modprobe mac80211_hwsim radios=4
# Crea wlan0, wlan1, wlan2, wlan3

# Verificar
iw dev
iwconfig

# Quitar
sudo modprobe -r mac80211_hwsim
```

### Caracteristicas

- Simula radios completas con soporte mac80211
- Todas las herramientas standard funcionan (aircrack-ng, kismet, wireshark, etc.)
- Monitor mode, inyeccion y active monitor mode funcionan
- Puede simular cualquier canal (ignora regulaciones, porque no hay RF real)
- Soporta multiples bandas y protocolos

### Limitaciones vs Hardware Real

| Aspecto | mac80211_hwsim | Hardware real |
|---------|---------------|---------------|
| Propagacion RF | Perfecta (sin perdida) | Sujeta a distancia, obstaculos, interferencia |
| Canales | Cualquiera, sin regulacion | Limitado por regulacion regional |
| Latencia | Minima (memoria) | Variable (dependiente de RF) |
| Packet loss | 0% por defecto | Variable |
| Signal strength | Simulada (estatica) | Real (dinamica) |
| Roaming | Simplificado | Complejo (varies por AP, señal, MFP) |
| WIDS evasion | No aplica | Relevante en engagement real |
| Driver bugs | No aplica | Comunes (RTL8812AU, etc.) |

**Conclusion:** mac80211_hwsim es perfecto para aprender tecnicas y practicar comandos. No reemplaza la experiencia con hardware real para engagements profesionales, pero cubre ~80% de las habilidades necesarias.

---

## Otros Labs de Practica

### HTB Academy — WiFi Courses

| Curso | Nivel | Contenido |
|-------|-------|-----------|
| Wi-Fi Penetration Testing Basics | Introductorio | Fundamentos, aircrack-ng, WPA2 |
| Attacking WPA3 Wi-Fi Networks | Intermedio | WPA3-SAE, Dragonblood, Transition Mode |

URL: [academy.hackthebox.com](https://academy.hackthebox.com/)

### TryHackMe

| Room | Contenido |
|------|-----------|
| WiFi Hacking 101 | Fundamentos de ataques WiFi |
| Networking | Conceptos de redes (base) |

### Pentester Academy — OSWP Prep

Laboratorio online con ejercicios especificos para certificacion OSWP.
URL: [pentesteracademy.com](https://www.pentesteracademy.com/)

---

## Entorno de Practica Ideal

```
Setup recomendado para estudio:
1. VM con WiFiChallenge Lab (tecnicas basicas, retos guiados)
2. Adaptador Alfa AWUS036ACM o NHA (practica con hardware real)
3. Router viejo configurado como AP de prueba (escenarios custom)
4. Kali Linux como maquina atacante

Para Red Team:
  + Alfa AWUS036AXML (WiFi 6E)
  + Segundo adaptador para Evil Twin
  + Laptop con buena GPU para crackeo in-situ
```
