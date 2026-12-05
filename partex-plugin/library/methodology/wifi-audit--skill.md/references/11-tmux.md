# 11 — Workflow con tmux

## Configuracion (~/.tmux.conf)

```bash
unbind C-b
set-option -g prefix C-a
bind | split-window -h
bind - split-window -v
bind r source-file ~/.tmux.conf \; display "Reloaded"
set -g mouse on
set -g history-limit 10000
set -g base-index 1
set -g status-right "#[fg=yellow]%H:%M %d-%b"
```

## Comandos Esenciales

```bash
# Sesiones
tmux new -s auditoria          # crear
tmux attach -t auditoria       # reconectar
tmux ls                        # listar

# Ventanas (prefijo = Ctrl+a)
Ctrl+a c     # nueva ventana
Ctrl+a n/p   # siguiente/anterior
Ctrl+a ,     # renombrar

# Paneles
Ctrl+a |     # dividir horizontal
Ctrl+a -     # dividir vertical
Ctrl+a flechas   # navegar
Ctrl+a z     # zoom panel
```

---

## Layout 1: Reconocimiento Pasivo

```
┌──────────────────────────┬──────────────────────────┐
│   airodump-ng (escaneo)  │   kismet (monitoreo)     │
├──────────────────────────┴──────────────────────────┤
│         tshark (probe requests tiempo real)         │
└─────────────────────────────────────────────────────┘
```

```bash
tmux new-session -d -s recon
tmux send-keys -t recon "airodump-ng --band abg wlan0mon -w /tmp/recon_$(date +%Y%m%d_%H%M)" Enter
tmux split-window -h -t recon
tmux send-keys -t recon "kismet -c wlan0mon --log-prefix /tmp/kismet_$(date +%Y%m%d)" Enter
tmux split-window -v -t recon:0.0
tmux send-keys -t recon "tshark -i wlan0mon -Y 'wlan.fc.type_subtype == 0x04' -T fields -e wlan.sa -e wlan.ssid 2>/dev/null | grep -v '^$'" Enter
tmux attach -t recon
```

---

## Layout 2: Captura + Deauth

```
┌────────────────────────────────┬──────────────────┐
│  airodump-ng (red objetivo)    │  NOTAS/registro  │
├────────────────────────────────┴──────────────────┤
│             aireplay-ng (deauth)                  │
└───────────────────────────────────────────────────┘
```

```bash
TARGET_BSSID="AA:BB:CC:DD:EE:FF"; TARGET_CH="6"
OUTPUT="/tmp/handshake_$(date +%Y%m%d_%H%M)"
tmux new-session -d -s capture
tmux send-keys -t capture "airodump-ng -c $TARGET_CH --bssid $TARGET_BSSID -w $OUTPUT wlan0mon" Enter
tmux split-window -h -t capture
tmux send-keys -t capture "echo '=== REGISTRO ===' && echo 'Inicio: '$(date)" Enter
tmux split-window -v -t capture:0.0
# Panel 3 listo para: aireplay-ng -0 5 -a $TARGET_BSSID wlan0mon
tmux attach -t capture
```

---

## Layout 3: Crackeo Paralelo

```
┌─────────────────────────┬─────────────────────────┐
│  hashcat GPU rockyou    │  hashcat GPU numerico   │
├─────────────────────────┴─────────────────────────┤
│           watch --show (progreso)                 │
└───────────────────────────────────────────────────┘
```

```bash
HASH="/tmp/hash.hc22000"
tmux new-session -d -s crack
tmux send-keys -t crack "hashcat -m 22000 $HASH /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule --status --status-timer=30" Enter
tmux split-window -h -t crack
tmux send-keys -t crack "hashcat -m 22000 $HASH -a 3 ?d?d?d?d?d?d?d?d --status 2>/dev/null" Enter
tmux split-window -v -t crack:0.0
tmux send-keys -t crack "watch -n 30 'hashcat -m 22000 $HASH --show 2>/dev/null'" Enter
tmux attach -t crack
```

---

## Script Sesion Maestra

```bash
#!/bin/bash
# audit_session.sh — crea sesion completa de auditoria

SESSION="wifi_audit"
DATE=$(date +%Y%m%d_%H%M)
AUDIT_DIR="/tmp/audit_$DATE"
mkdir -p $AUDIT_DIR

tmux new-session -d -s $SESSION -x 240 -y 60

# Ventana 1: Reconocimiento (3 paneles)
tmux rename-window -t $SESSION:1 "Recon"
tmux split-window -h; tmux split-window -v -t $SESSION:1.1

# Ventana 2: Ataques activos
tmux new-window -t $SESSION -n "Attacks"
tmux split-window -h; tmux split-window -v -t $SESSION:2.1

# Ventana 3: Crackeo
tmux new-window -t $SESSION -n "Crack"
tmux split-window -h

# Ventana 4: Post-explotacion
tmux new-window -t $SESSION -n "PostExploit"
tmux split-window -h

tmux select-window -t $SESSION:1
tmux attach -t $SESSION
```
