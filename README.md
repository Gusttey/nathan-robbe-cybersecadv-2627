# Unbreakable - Uitrol door Robbe Augustyns en Nathan Cordier
# DEZE README IS NIET FINAAL!

Starter app voor het vak Cyber Security Advanced aan AP Hogeschool.

Unbreakable is een kleine berichtenapp. Je kiest een naam, je stuurt berichten naar anderen en je leest je inbox. De app werkt, maar is nog helemaal niet veilig. Doorheen het semester maken jullie ze beter: een pipeline en een WAF, cryptografie, inloggen, autorisatie en geheimenbeheer.

> **Let op:** deze app bevat bewust zwakke plekken. Gebruik ze enkel in je eigen labomgeving en nooit met echte gegevens.

## Starten

Je hebt enkel Docker nodig, met de compose plugin.

```bash
git clone <jouw repo>
cd <jouw repo>
docker compose up -d --build
```

Surf daarna naar `http://localhost:8080`, of naar poort 8080 van je server. Vul een naam in, bijvoorbeeld **Anna** of **Bram**. De databank start leeg.

Stoppen doe je met `docker compose down`. Wil je opnieuw beginnen met een lege databank, gebruik dan `docker compose down -v`.

Leeft de app? `curl http://localhost:8080/health` geeft `ok`.

## Opbouw

De app bestaat uit twee delen in één container: een single page app (SPA) die in je browser draait, en een API op de server. De SPA praat met de API in JSON. Open de developer tools van je browser (tabblad Network) om te zien wat er over en weer gaat.

```
docker-compose.yml          de app en een PostgreSQL databank
app/
  Program.cs                de API, en opstarten van de databank
  Models/Message.cs         een bericht
  Data/                     databanktoegang (Entity Framework Core)
  wwwroot/                  de SPA
    index.html
    js/app.js               de schermen
    js/api.js               alle calls naar de API
    js/crypto.js            versleutelen (modulo 37) en HMAC, enkel in de browser
    lib/                    Bootstrap en jQuery
docs/
  threat-model.md           architectuur, data stores en dreigingen T1 tot T23
  architectuur.png          architectuurdiagram
  threat-model.png          threat model met de T-nummers per component
  bron/diagrammen.py        maakt beide afbeeldingen opnieuw (vereist Graphviz)
```

### De API

| Methode | Pad | Doet |
|---|---|---|
| GET | `/health` | leeft de app? |
| GET | `/api/users` | alle gekende namen |
| GET | `/api/messages` | je inbox, optioneel `?from=<naam>` |
| GET | `/api/messages/{id}` | één bericht |
| POST | `/api/messages` | bericht versturen |
| DELETE | `/api/messages/{id}` | bericht verwijderen |
| GET | `/api/messages/export` | je inbox als JSON |

Wie je bent, stuurt de SPA mee in de header `X-User`.

Technologie: ASP.NET Core minimal API op .NET 10, Entity Framework Core met PostgreSQL 17, en vanilla JavaScript met Bootstrap, zonder build stap.

### Versleuteling

De browser versleutelt elk bericht met een one-time pad in modulo 37 (A-Z, 0-9 en `_` voor een spatie) en berekent een HMAC SHA256 over het regelnummer en de ciphertext. De server krijgt enkel de ciphertext, het regelnummer en de MAC.

Het codeboek en de HMAC-sleutel wissel je vooraf uit, buiten de app. Ze horen niet op de server en niet in deze repo. Elke regel gebruik je maar één keer. Web Crypto werkt enkel via HTTPS of op localhost.

## Herkomst

Gebaseerd op [websec-vulnerable-dotnetcore](https://github.com/Splynter-Security/websec-vulnerable-dotnetcore), omgebouwd tot een berichtenapp met een SPA en een API, en bijgewerkt naar .NET 10.
