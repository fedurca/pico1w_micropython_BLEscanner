import network
import socket
from machine import Pin, PWM
import neopixel
import time
import json
import gc

# --- 1. Nastavení hardwaru desky ---
btn_a = Pin(18, Pin.IN, Pin.PULL_UP)
btn_b = Pin(19, Pin.IN, Pin.PULL_UP)

buzzer = PWM(Pin(9))
buzzer.duty_u16(0)

num_pixels = 2
pixels = neopixel.NeoPixel(Pin(22), num_pixels)

# Globální stavové proměnné
current_led = "Vypnuto"
current_buzzer = False
debug_logs = ["Systém nastartován. Vítejte ve Wukong WebREPL!"]

def add_log(msg):
    print(msg) # Pošle do fyzické sériové linky v Thonny
    debug_logs.append(msg)
    if len(debug_logs) > 15: # Udržuje jen posledních 15 zpráv v paměti
        debug_logs.pop(0)

# Ochrana proti zákmitům a sledování změny tlačítek
last_a = 1
last_b = 1

# --- 2. Vytvoření Wi-Fi sítě ---
ap = network.WLAN(network.AP_IF)
ap.active(True)
ap.config(essid='Wukong-Pico', security=0) 

while not ap.active():
    pass
print(f"Wi-Fi spuštěna! IP: {ap.ifconfig()[0]}")

# --- 3. Služby (DNS pro Captive Portal + HTTP) ---
dns_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns_s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
dns_s.bind(('', 53))
dns_s.setblocking(False)

http_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
http_s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
http_s.bind(('', 80))
http_s.setblocking(False)
http_s.listen(5)

# --- Pomocné funkce ---
def url_unquote(s):
    res = s.split('%')
    for i in range(1, len(res)):
        try:
            res[i] = chr(int(res[i][:2], 16)) + res[i][2:]
        except:
            res[i] = '%' + res[i]
    return "".join(res).replace('+', ' ')

def get_html():
    return """<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Wukong Live</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #121212; color: #fff; margin: 0; padding: 20px; text-align: center; }
        .panel { background: #1e1e1e; padding: 20px; border-radius: 12px; margin-bottom: 20px; box-shadow: 0 4px 6px rgba(0,0,0,0.3); }
        .btn { padding: 12px 24px; margin: 5px; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; transition: 0.2s; }
        .btn:active { transform: scale(0.95); }
        .b-on { background: #4CAF50; color: white; } .b-off { background: #F44336; color: white; }
        .l-red { background: #E53935; color: white; } .l-blue { background: #1E88E5; color: white; } .l-off { background: #757575; color: white; }
        .status-dot { display: inline-block; width: 15px; height: 15px; border-radius: 50%; background: #555; margin-right: 10px; vertical-align: middle; }
        .active-dot { background: #4CAF50; box-shadow: 0 0 10px #4CAF50; }
        #terminal { background: #000; color: #0f0; font-family: monospace; text-align: left; padding: 10px; height: 150px; overflow-y: auto; border-radius: 6px; font-size: 14px; margin-bottom: 10px; }
        .repl-input { display: flex; }
        .repl-input input { flex-grow: 1; background: #222; border: 1px solid #444; color: #0f0; font-family: monospace; padding: 10px; outline: none; }
        .repl-input button { background: #444; color: white; border: none; padding: 0 20px; cursor: pointer; }
    </style>
</head>
<body>
    <h2>Wukong2040 Live Control</h2>
    
    <div class="panel">
        <h3>Stav hardwaru</h3>
        <p><span id="dot_a" class="status-dot"></span> Tlačítko A</p>
        <p><span id="dot_b" class="status-dot"></span> Tlačítko B</p>
    </div>

    <div class="panel">
        <h3>Periferie</h3>
        <button class="btn b-on" onclick="akce('buzzer=1')">Bzučák ZAP</button>
        <button class="btn b-off" onclick="akce('buzzer=0')">Bzučák VYP</button>
        <br><br>
        <button class="btn l-red" onclick="akce('led=red')">LED Červená</button>
        <button class="btn l-blue" onclick="akce('led=blue')">LED Modrá</button>
        <button class="btn l-off" onclick="akce('led=off')">LED Zhasnout</button>
    </div>

    <div class="panel">
        <h3>Live Debug & WebREPL</h3>
        <div id="terminal"></div>
        <div class="repl-input">
            <input type="text" id="cmd" placeholder="Zadejte Python příkaz (např. print('test') nebo 5+5)" onkeypress="if(event.keyCode==13) poslatCmd()">
            <button onclick="poslatCmd()">Odeslat</button>
        </div>
    </div>

    <script>
        async function updateState() {
            try {
                let res = await fetch('/api/state');
                let data = await res.json();
                
                // Aktualizace teček tlačítek
                document.getElementById('dot_a').className = data.btn_a == 0 ? 'status-dot active-dot' : 'status-dot';
                document.getElementById('dot_b').className = data.btn_b == 0 ? 'status-dot active-dot' : 'status-dot';
                
                // Přidání nových logů do terminálu
                if (data.logs.length > 0) {
                    let term = document.getElementById('terminal');
                    data.logs.forEach(msg => { term.innerHTML += msg + "<br>"; });
                    term.scrollTop = term.scrollHeight; // Auto-scroll dolů
                }
            } catch (e) {}
        }
        
        // Asynchronní smyčka - každých 500 ms si řekne o aktuální stav Pica
        setInterval(updateState, 500);

        async function akce(cmd) { await fetch('/api/action?' + cmd); }
        
        async function poslatCmd() {
            let input = document.getElementById('cmd');
            let cmdText = input.value;
            if (!cmdText) return;
            input.value = '';
            await fetch('/api/repl?cmd=' + encodeURIComponent(cmdText));
        }
    </script>
</body>
</html>"""

# --- 4. Hlavní nekonečná smyčka ---
print("Systém běží. Čekám na klienty...")
while True:
    # --- A. Obsluha hardwarových tlačítek ---
    val_a = btn_a.value()
    val_b = btn_b.value()
    
    if val_a == 0 and last_a == 1: add_log("HW: Tlačítko A stisknuto")
    if val_a == 1 and last_a == 0: add_log("HW: Tlačítko A uvolněno")
    if val_b == 0 and last_b == 1: add_log("HW: Tlačítko B stisknuto")
    if val_b == 1 and last_b == 0: add_log("HW: Tlačítko B uvolněno")
        
    last_a, last_b = val_a, val_b

    # --- B. Obsluha DNS (Captive Portal) ---
    try:
        data, addr = dns_s.recvfrom(1024)
        ip = ap.ifconfig()[0]
        ip_bytes = bytes(map(int, ip.split('.')))
        odpoved = data[:2] + b'\x81\x80' + data[4:6] + b'\x00\x01\x00\x00\x00\x00' + data[12:] + b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04' + ip_bytes
        dns_s.sendto(odpoved, addr)
    except OSError: pass

    # --- C. Obsluha Webserveru ---
    try:
        conn, addr = http_s.accept()
        conn.settimeout(0.5)
        req = conn.recv(1024).decode('utf-8')
        
        if req:
            req_line = req.split('\r\n')[0]
            path = req_line.split(' ')[1] if len(req_line.split(' ')) > 1 else '/'
            
            if path.startswith('/api/state'):
                # Požadavek z JavaScriptu na aktuální stav
                stav = {
                    "btn_a": val_a,
                    "btn_b": val_b,
                    "buzzer": current_buzzer,
                    "led": current_led,
                    "logs": debug_logs.copy()
                }
                debug_logs.clear() # Vymaže přečtené logy, aby se neposílaly znovu
                
                odpoved = json.dumps(stav)
                conn.send('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n')
                conn.sendall(odpoved)
                
            elif path.startswith('/api/action'):
                # Ovládání z webu
                if 'buzzer=1' in path:
                    buzzer.freq(440); buzzer.duty_u16(30000); current_buzzer = True
                    add_log("WEB: Bzučák ZAPNUT")
                elif 'buzzer=0' in path:
                    buzzer.duty_u16(0); current_buzzer = False
                    add_log("WEB: Bzučák VYPNUT")
                elif 'led=red' in path:
                    for i in range(num_pixels): pixels[i] = (255,0,0)
                    pixels.write(); current_led = "red"
                    add_log("WEB: LED Červená")
                elif 'led=blue' in path:
                    for i in range(num_pixels): pixels[i] = (0,0,255)
                    pixels.write(); current_led = "blue"
                    add_log("WEB: LED Modrá")
                elif 'led=off' in path:
                    for i in range(num_pixels): pixels[i] = (0,0,0)
                    pixels.write(); current_led = "off"
                    add_log("WEB: LED Zhasnuta")
                    
                conn.send('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n')
                
            elif path.startswith('/api/repl?cmd='):
                # Zpracování příkazu z webové konzole
                cmd_raw = path.split('cmd=')[1].split(' ')[0]
                cmd = url_unquote(cmd_raw)
                add_log(f">>> {cmd}")
                try:
                    # Nejdřív zkusíme eval (pro zjištění výsledku matematiky atd.)
                    vysledek = str(eval(cmd))
                    add_log(vysledek)
                except:
                    try:
                        # Pokud eval neprojde (např. deklarace proměnné), provedeme exec
                        exec(cmd)
                        add_log("Provedeno.")
                    except Exception as e:
                        add_log(f"Chyba: {e}")
                        
                conn.send('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n')
                
            else:
                # Jakýkoliv jiný požadavek (včetně úvodního nebo testů Captive Portalu) vrátí HTML
                conn.send('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n')
                conn.sendall(get_html())
                
        conn.close()
    except OSError: pass
    
    # Uvolnění paměti a pauza
    gc.collect()
    time.sleep_ms(20)