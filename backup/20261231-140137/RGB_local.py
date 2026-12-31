from machine import Pin, PWM
import neopixel
import time

print("--- Program startuje ---")

# Nastavení pinů
btn_a = Pin(18, Pin.IN, Pin.PULL_UP)
btn_b = Pin(19, Pin.IN, Pin.PULL_UP)
buzzer = PWM(Pin(9))
buzzer.duty_u16(0)

num_pixels = 2
pixels = neopixel.NeoPixel(Pin(22), num_pixels)

colors = [
    (255, 0, 0),   # Červená
    (0, 255, 0),   # Zelená
    (0, 0, 255),   # Modrá
    (0, 0, 0)      # Vypnuto
]

current_color_index = 3 
last_btn_b_state = 1

print("Piny připraveny. Zkuste zmáčknout tlačítko A nebo B.")

while True:
    # --- Tlačítko A ---
    if btn_a.value() == 0:
        print("Tlačítko A stisknuto -> Bzučím!")
        buzzer.freq(440)
        buzzer.duty_u16(30000)
    else:
        buzzer.duty_u16(0)
        
    # --- Tlačítko B ---
    current_btn_b_state = btn_b.value()
    if current_btn_b_state == 0 and last_btn_b_state == 1:
        current_color_index = (current_color_index + 1) % len(colors)
        selected_color = colors[current_color_index]
        
        print(f"Tlačítko B stisknuto -> Měním barvu na RGB: {selected_color}")
        
        for i in range(num_pixels):
            pixels[i] = selected_color
        pixels.write()
        
        time.sleep_ms(200) # Ochrana proti dvojkliku
        
    last_btn_b_state = current_btn_b_state
    time.sleep_ms(10)
