# Wukong BLE scanner

Skener, sniffer a logger Bluetooth Low Energy pro **Raspberry Pi Pico W** na desce ELECFREAKS Wukong2040. Běží v MicroPythonu, výsledky ukazuje na webu a stejné příkazy nabízí i přes USB.

## Co umí

- **Skenuje BLE reklamy** a pozná výrobce a druh zařízení (Apple, Google, Samsung, Xiaomi, iBeacon, AirTag a další).
- **Seskupuje měnící se MAC adresy**, které nejspíš patří jednomu zařízení, a ukazuje jistotu odhadu.
- **Páruje se bez PIN** a uloží si IRK zařízení. Podle něj ho pozná i po změně adresy. Potřebuje [upravený MicroPython](#párování-a-upravený-micropython).
- **Osoby a hlídání:** zařízení jde přiřadit osobě a hlásit její příchod a odchod.
- **Historie v CSV** na flash. Pětina celé flash zůstává vždy volná, nejstarší historie se maže sama. Soubory se jmenují `csv_*.py`, aby šly otevřít v editoru Thonny.
- **Wi-Fi:** připojí se k domácí síti. Když není dostupná, spustí vlastní síť s captive portálem a QR kódem v konzoli. Pokud na vlastní síti nikdo není, zhruba každou minutu zkouší domácí síť znovu.
- **Watchdog** desku po zaseknutí restartuje a důvod zapíše do `csv_crash.py`.
- **Záznam paketů** přes USB do souboru pcap pro Wireshark.

## Instalace

Na počítači je potřeba Python 3 a dva balíčky:

```sh
python3 -m pip install pyserial
python3 -m pip install --target .tools mpy-cross==1.29.0.post2
```

1. Nahrajte do Pica MicroPython **1.29.0** pro Pico W. Oficiální verze stačí na všechno kromě párování, pro párování použijte [upravenou](#párování-a-upravený-micropython).
2. Zkopírujte `config.example.json` na `config.json` a doplňte Wi-Fi a hesla. Soubor je v `.gitignore`.
3. Připojte Pico přes USB a spusťte:

   ```sh
   python3 upload_main.py
   ```

Skript nejdřív zazálohuje soubory z Pica do `backup/`, pak nahraje jen to, co se změnilo. `config.json` nahraje jen tehdy, když na Picu chybí, takže nastavení z webu nepřepíše.

Web je na adrese, kterou deska vypíše do konzole, nebo na `http://wukong.local`. Na vlastní síti desky je to `http://192.168.4.1`. Použijte `http`, ne `https`.

## Ovládání přes USB

Příkazy se píší na sériovou linku, seznam vypíše `HELP`. Odpověď je mezi řádky `<<<` a `>>>`. Z počítače jde příkaz poslat takto:

```sh
python3 tests/board.py state
python3 tests/board.py send PAIR
```

| Příkaz | Význam |
| --- | --- |
| `STATE` | celý stav a tabulka zařízení |
| `HISTORY`, `FILES`, `DOWNLOAD <soubor>` | historie a soubory CSV |
| `PAIR` | na 2 minuty povolí párování |
| `PAIR <id>` | zkusí se připojit ke konkrétnímu zařízení a spárovat ho |
| `PAIR STOP` | ukončí párování |
| `IRK <název> <klíč>` | vloží IRK ručně |
| `CONFIG <klíč> <hodnota>` | změní nastavení včetně hesel, platí po restartu |
| `RAW ON`, `RAW OFF` | výpis všech paketů, používá ho `usb_logger.py` |

Tlačítko A zapíná a vypíná sken. Krátký stisk B přepíná zvuk, dlouhý uloží data.

## Párování a upravený MicroPython

Telefony mění svou Bluetooth adresu, aby nešly sledovat. Adresa typu RPA se ale počítá z klíče **IRK** (Identity Resolving Key), který telefon předá při párování. Kdo klíč má, pozná telefon pod každou novou adresou.

Oficiální MicroPython 1.29.0 pro Pico W má párování vypnuté. Složka `firmware/` proto obsahuje záplatu `pairing.patch`, která:

- zapne párování a ukládání klíčů v knihovně BTstack,
- zapne LE Secure Connections, k tomu přidá knihovnu micro-ecc,
- přihlásí se k událostem BTstack Security Manageru a potvrdí párování bez PIN (Just Works),
- předá IRK do Pythonu,
- při každém startu Bluetooth vytvoří náhodné kořenové klíče místo nulových,
- neúspěšné nebo zrušené připojení už nehlásí jako navázané.

### Sestavení

Potřebujete `cmake`, `ninja`, `picotool`, `make`, `curl`, překladač pro počítač a [Arm GNU Toolchain](https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads) (`arm-none-eabi-gcc`). Všechny musí být v `PATH`. Vyzkoušeno na macOS s verzí 14.3.Rel1.

```sh
firmware/build.sh
```

Skript stáhne zdrojové kódy MicroPythonu 1.29.0 do `.tools/fw`, použije záplatu a vytvoří `firmware/wukong-pairing.uf2`. Archiv má asi 160 MB.

Ruční postup ve složce se zdrojovými kódy:

```sh
patch -p1 < /cesta/k/repu/firmware/pairing.patch
make -C mpy-cross
cmake -S ports/rp2 -B build -G Ninja -DMICROPY_BOARD=RPI_PICO_W
ninja -C build
```

### Nahrání

1. Zazálohujte data: `python3 upload_main.py --backup`.
2. Odpojte Pico, držte tlačítko **BOOTSEL** a znovu ho připojte. Objeví se disk `RPI-RP2`.
3. Zkopírujte na něj UF2:

   ```sh
   cp firmware/wukong-pairing.uf2 /Volumes/RPI-RP2/
   ```

   Případně `picotool load -v firmware/wukong-pairing.uf2 && picotool reboot`.
4. Nahrajte aplikaci: `python3 upload_main.py`.

Úložiště má stejné místo i velikost jako v oficiální verzi, takže soubory na Picu zůstanou. Zpět se vrátíte nahráním oficiálního UF2.

### Spárování telefonu

1. Na webu klikněte na **Povolit párování**.
2. Do 2 minut otevřete na telefonu nastavení Bluetooth a vyberte **Wukong BLE**.
3. Na webu se objeví `uložen IRK pro Pair-1`. Deska se potom sama odpojí, to je v pořádku.

Vyzkoušeno se Samsungem Galaxy S26. Tlačítko **Spárovat** u konkrétního zařízení funguje jen tehdy, když zařízení přijme příchozí spojení, což telefony většinou neudělají.

### Jak se IRK přečte a odkud

1. Telefon při párování pošle svůj IRK po zašifrovaném spojení. BTstack ho uloží do své tabulky `le_device_db` v RAM a ohlásí událost `SM_EVENT_IDENTITY_CREATED`.
2. Záplata v `extmod/btstack/modbluetooth_btstack.c` na ni zareaguje, klíč si vyžádá funkcí `le_device_db_info()` a předá ho do Pythonu v události `_IRQ_SET_SECRET` (číslo 30, typ 11). Klíčem záznamu je typ adresy a pevná adresa zařízení, hodnotou 16 bajtů IRK.
3. `_irq()` v `radio.py` si IRK odloží. Po události `_IRQ_ENCRYPTION_UPDATE` s příznakem `bonded` ho zpracuje `_finish_pair()`.
4. Pokud se telefon připojil z adresy RPA, ověří se, že z klíče opravdu vychází. Spočítá se AES-128 z prvních tří bajtů adresy a poslední tři bajty výsledku se porovnají se zbytkem adresy. Klíč, který nesedí, se neuloží.
5. IRK se uloží do `config.json` na Picu. Tím přežije restart a hned se podle něj přiřadí i dříve zachycené adresy.

Samotné spárování drží BTstack jen v RAM a po restartu ho zapomene. Na rozpoznávání telefonu to vliv nemá, k tomu stačí uložený IRK.

## Soukromí a bezpečnost

- **IRK je citlivý údaj.** Kdo ho má, může telefon sledovat. Leží nešifrovaně v `config.json` na Picu a v zálohách ve složce `backup/`.
- Web běží po nešifrovaném HTTP, patří jen do důvěryhodné sítě.
- PIN (`CONFIG pin <hodnota>`) chrání jen změny. Číst data může každý v síti.
- Během výzvy se může spárovat kdokoli v dosahu. Just Works nechrání před útočníkem uprostřed spojení.
- Ukládejte a sledujte jen svá zařízení, nebo zařízení lidí, kteří s tím souhlasí.

## Omezení

- Wi-Fi a Bluetooth sdílejí jedno rádio, část paketů se proto nezachytí. Během párovací výzvy sken poslouchá jen pětinu času.
- Seskupení adres bez IRK je odhad.
- Pico nehlásí rádiový kanál ani CRC. V pcap je proto vždy kanál 37 a CRC je dopočítané.

## Soubory

| Soubor | Obsah |
| --- | --- |
| `main.py`, `guard.py` | spuštění, watchdog, restart po pádu |
| `app.py` | Wi-Fi, tlačítka, zvuk, hlavní smyčka |
| `radio.py` | sken a párování |
| `ble_decode.py`, `ble_extra.py` | rozbor reklamních paketů |
| `identity.py`, `people.py` | seskupování adres, osoby, rozpoznání podle IRK |
| `store.py` | čas, nastavení a soubory na flash |
| `portal.py`, `api.py`, `index.html` | webový server, příkazy a stránka |
| `firmware/` | záplata MicroPythonu a skript na sestavení |
| `upload_main.py`, `usb_logger.py` | nahrání do Pica a záznam paketů na počítači |
| `tests/` | testy na počítači a kontroly připojené desky |

## Testy

```sh
python3 -m unittest discover -s tests
```

Testy běží na počítači bez desky, Bluetooth je v nich simulované. Kontroly připojené desky jsou v `tests/board.py`.
