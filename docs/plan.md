---
name: "Náprava BLE snifferu"
overview: "Šest kroků, po každém zůstane na desce funkční verze: nejdřív chyby, které shazují logger a kazí data, potom RAM a záznam přes USB, čas a několikadenní historie, spolehlivé seskupování, web a nakonec rádio s upozorněními."
todos:
  - id: "critical-fixes"
    content: "Krok 1: opravit pád na hx, načítání stavu po restartu, capture.csv, prune_groups, UTF-8, esc() na webu, tlačítko A, vypnout debug, zrychlit upload a nasadit"
    status: in_progress
  - id: "modules-raw-usb"
    content: "Krok 2: rozdělit firmware na .mpy moduly, přidat kruhovou frontu s ble_dropped, neblokující HTTP, větší tabulku zařízení a usb_logger.py s PCAP"
    status: in_progress
  - id: "time-history-flash"
    content: "Krok 3: UTC čas a csv_boots.py, souhrny po 15 minutách v csv_hist_*.py, hlídání CSV_LIMIT, delší intervaly zápisu a watchdog"
    status: pending
  - id: "identity"
    content: "Krok 4: pořídit 45min záznam, napsat testy na Macu, předělat slučování a rozdělování skupin, číst všechny Apple bloky, přidat dekodéry a osoby podle IRK"
    status: in_progress
  - id: "web-api"
    content: "Krok 5: config.json, POST s hlavičkou a volitelným PINem, stahování, flush, mazání dat a osob"
    status: in_progress
  - id: "radio-alerts"
    content: "Krok 6: aktivní/pasivní sken, volnější okno s Wi-Fi klientem, tlačítko B a upozornění na příchod a odchod"
    status: pending
  - id: "soak-test"
    content: "Noční běh: zkontrolovat souvislost historie, velikost CSV, ztracené pakety, volnou RAM a restarty"
    status: pending
isProject: false
---

# Náprava BLE snifferu: pády, seskupování a několikadenní historie

Plán vychází z kontroly [main.py](/Users/fedurca/micropython_pm2/main.py) a [index.html](/Users/fedurca/micropython_pm2/index.html) a ze záchytů z bootů 39 a 53. Ty hned na začátku zkopíruju z `/tmp` do `tests/data/`. Před každým nahráním zálohuju firmware i CSV na Macu do `backup/`.

```mermaid
flowchart LR
  irq["BLE IRQ"] --> ring["Kruhová fronta, 64 paketů"]
  ring --> decode["ble_decode"]
  ring -->|"RAW ON"| usb["USB do počítače, PCAP"]
  decode --> identity["identity"]
  identity --> ram["Tabulka v RAM"]
  ram --> web["Web a USB API"]
  ram --> store["Souhrny po 15 minutách na flash"]
```

## 1. Kritické opravy, nasadit hned

- **Pád na `hx`:** na řádek 1293 patří `_hex(raw)[:24]`. Volání `ble_drain()` (1612, 2080, 2106, 2142) nahradí jedna obálka, která zachytí a započítá každou výjimku. Duplicitní volání ve smyčce zmizí.
- **Stav po restartu:** `remember()` načte `addr_type` jako číslo a obnoví `time_sync`, `adv_hex` a `rsp_hex`. `touch()` nastaví `addr_type` už před `merge_decoded()`, jinak náhodné adresy dostávají falešné stabilní ID `MAC:`. Už uložená falešná ID se při načtení zahodí.
- **Přepisování novějších dat:** `capture.csv` se načte, jen když chybí `csv_capture.py` (řádky 529–532).
- **Skupiny:** `prune_groups()` nesmí smazat skupinu s osobou nebo popisem. LF je navázaný na G296, která už neexistuje. ID skupiny se v CSV přestane krátit na 16 znaků.
- **Web:** `query_value()` bude dekódovat UTF-8 z bajtů. V `index.html` projdou všechny vkládané hodnoty funkcí `esc()`.
- **Tlačítko A:** ošetření zákmitů 50 ms a načtení skutečného počátečního stavu.
- **Zápis souborů:** `os.rename()` bez předchozího `os.remove()`. Littlefs má cíl přepsat atomicky, ověřím to na desce.
- **Úklid:** odstraním `state_obj()`, `device_rows()`, mDNS kód a prázdné LED funkce. Debug log vypnu, zůstane jen poslední chyba.
- **Nahrávání:** [upload_main.py](/Users/fedurca/micropython_pm2/upload_main.py) u každého z 330 bloků zbytečně čeká 0,4 s, celkem 132 s. Bude číst jen do promptu a nový soubor přejmenuje až po kontrole velikosti.

## 2. RAM, moduly a záznam přes USB

- **Moduly** `ble_decode`, `identity`, `store`, `portal` a `app` přeložím přes `mpy-cross` 1.29.0 (stejná verze jako firmware) a použiju `const()`. `main.py` je jen spustí. Dekodéry, seskupování a web půjdou testovat i na Macu.
- **Kruhová fronta** na 64 paketů (2,6 KB) a čítač `ble_dropped` v `/api/state`.
- **Blokování webem:** nečinné HTTP spojení dnes zastaví smyčku až na 1,2 s, pomalé až na 6 s. Při asi 35 paketech za sekundu se fronta o 32 místech zaplní do sekundy. Čtení přejde na `poll()` a fronta se bude vybírat i během odesílání.
- **Tabulka zařízení** z 36 aspoň na 64 míst. V bootu 53 bylo jen náhodných MAC aktivních 33 najednou. Při zaplnění se nejdřív vyřadí anonymní. `view_rows()` bude vracet řádky po jednom.
- **Surový záznam:** po `RAW ON` jde na USB každý paket. Nový `usb_logger.py` ho uloží do PCAP pro Wireshark (LINKTYPE 256), asi 200 MB denně. Poběží na Macu i na Raspberry Pi 5. Když se skript 30 s neozve, Pico záznam vypne.

## 3. Čas, historie a flash

- **Čas:** všude UTC jako celé číslo (float by měl přesnost jen 128 s), na místní čas ho převede prohlížeč. RTC se bude do synchronizace brát jako nedůvěryhodné. Thonny do něj zapisuje místní čas a firmware pak přičte další hodinu.
- **Záznamy před synchronizací:** každý řádek nese `boot` a dobu běhu, `csv_boots.py` k nim doplní začátek bootu v UTC. Správný čas tak dostanou i zpětně.
- **Doba běhu** se bude sčítat ve smyčce, protože `ticks_diff()` přeteče po 6,2 dne.
- **Stálá zařízení:** každých 15 minut řádek `boot,uptime_s,dev,n,min,avg,max`. Patří sem zařízení se stabilním ID, popisem, osobou nebo přítomností přes 15 minut. Jejich seznam bude v `csv_devices.py` a nezmizí, ani když vypadnou z RAM.
- **Ostatní MAC:** jednou za hodinu počet adres a paketů podle typu.
- **Soubory** `csv_hist_*.py` po 16 KB, maže se vždy jen nejstarší. `CSV_LIMIT` bude hlídat všechny CSV dohromady, takže historie vydrží odhadem 3,5–5 dní, o něco méně, než jsem psal v otázce. Starou `csv_rssi_history.py` nejdřív stáhnu do Macu a pak z Pica smažu.
- **Zápisy:** historie po 15 minutách, CSV a skupiny po 10 minutách a jen při změně. Výpadek napájení stojí nejvýš 15 minut dat. Hrubým odhadem klesne počet smazaných bloků z 23–38 tisíc denně (zhruba rok životnosti) asi na tisíc.
- **Watchdog** krmí hardwarový časovač, dokud žije hlavní smyčka. Ctrl-C ho vypne, aby desku neresetoval Stop v Thonny ani nahrávání.

```python
def feed(_):                       # Timer(period=2000, hard=True)
    if time.ticks_diff(time.ticks_ms(), alive[0]) < 30000:
        wdt.feed()                 # WDT(timeout=8000)

# při KeyboardInterrupt:
machine.mem32[0x40058000] &= ~(1 << 30)
```

- **Po pádu** se důvod uloží do `csv_crash.py` a deska se restartuje. Po třech pádech do minuty zůstane v REPL.

## 4. Identita zařízení a osob

- **Testovací data:** 45minutový záznam přes USB a oba uložené záchyty. Seskupování odladím přehráváním na Macu.
- **Typ adresy** podle `addr[0] & 0xC0`. Static random bude stabilní kromě FindMy (`0x12`), AirPods (`0x07`) a služby `0xFCB2`.
- **Sloučení** až po 60 s čekání, a jen když starší MAC utichla ve chvíli, kdy se objevila nová, sedí otisk rámce a kandidát je jediný.
- **Rozdělení**, jakmile se starší MAC znovu ozve.
- **Silné klíče** slučují hned: stejný obsah Nearby nebo Handoff ve stejnou dobu a IPv4 adresa z AirPlay.
- **Důsledek:** v dosahu bylo najednou 7 MAC Microsoft a 6–9 Nearby, takže se často nesloučí nic. Anonymních řádků přibude, ale skupinám půjde věřit.
- **Otisk rámce:** pořadí AD typů, Flags, TX Power, délky a typy Apple bloků. Interval vysílání přidám, až budou z kroku 2 známé ztráty.
- **Apple:** přečtou se všechny bloky v rámci. FindMy s délkou 25 je odloučený od majitele, s délkou 2 je u něj. Model a baterie AirPods jen z 25bajtového rámce.
- **Nové dekodéry:** `0xFCB2` (sledovače), Fast Pair, SmartTag, Tile, Ruuvi, MiBeacon, BTHome a Open Drone ID. V záchytech jsou jen první dva, ostatní ověřím pouze na zveřejněných vzorcích.
- **Osoby podle IRK:** iPhone nebo Apple Watch jde poznat i po změně MAC podle klíče IRK. Najdeš ho v Klíčence na Macu se stejným Apple účtem a Pico ho ověří přes `cryptolib`. Bez klíče je přiřazení jen tak spolehlivé jako seskupování.

## 5. Web a API

- **`config.json`** pro Wi-Fi, AP, PIN, IRK, režim skenu a debug. Převezme dnešní hodnoty a přes web nepůjde stáhnout. Heslo AP doporučuju změnit, rozhodnutí nechám na tobě.
- **Změny stavu** jen přes POST s hlavičkou `X-Wukong: 1`, kterou cizí stránka bez svolení serveru nepošle. PIN bude volitelný.
- **Export:** `/api/download` pro pevný seznam `csv_*.py`, dále `/api/flush`, `/api/clear` s potvrzením a mazání osob. Zbyla tam i moje `TestOsoba`.
- **PCAP jen přes USB:** čtvrtinu flash by zaplnil asi za 90 s a přes HTTP by blokoval web.

## 6. Rádio, tlačítko B a upozornění

- **Sken:** přepínač aktivní/pasivní, výchozí aktivní. Pasivní přijde o názvy, které chodí jen v odpovědi na dotaz (EF-R350913, MeetUp Soft Remote, WF-C510-GFP). S připojeným Wi-Fi klientem se okno uvolní z 30/40 ms na 30/80 ms.
- **Tlačítko B:** krátký stisk přepne zvuk, dlouhý hned zapíše data na flash. LED zůstanou zhasnuté, povolí je jen volba v `config.json`.
- **Upozornění:** příznak `alert` u osoby nebo zařízení, pípnutí při příchodu a po 5 minutách ticha při odchodu. V domácí síti volitelně UDP syslog. MQTT a webhook zatím vynechám kvůli RAM.

## Ověření

- **Krok 1:** paket obsahující jen Flags logger neshodí, počty paketů a „First seen“ přežijí restart, 30 minut běhu bez chyby.
- **Krok 2:** `ble_dropped` pod 1 % a aspoň 60 KB volné RAM při 64 zařízeních.
- **Krok 3:** Stop v Thonny, nahrávání ani 10 minut v REPL desku neresetují, záměrné zaseknutí ano. Po nočním běhu je historie souvislá a všechny CSV mají dohromady nejvýš 217 088 B.
- **Krok 4:** žádná skupina neobsahuje MAC, které vysílají souběžně s jiným obsahem. Dnes to platilo pro všech 6 ověřitelných dvojic.
- **Kroky 5 a 6:** web otestuju na Macu proti uloženým datům. K AP Pica Mac připojovat nebudu.

## Co potřebuju od tebe

- Připojené USB a zavřené Thonny při nahrávání a záznamu.
- Po krocích 2 a 5 pár minut se dvěma telefony na webu Pica.
- Volitelně IRK telefonu, který patří k LF.
- Čas: asi 2–3 hodiny, většinu zabere měření na desce. Potom jedna noc na zkoušku výdrže.
