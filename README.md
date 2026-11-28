# Unbreakable - Uitrol door Robbe Augustyns en Nathan Cordier
# DEZE README IS NIET FINAAL!

Starter app voor het vak Cyber Security Advanced aan AP Hogeschool.

Unbreakable is een kleine berichtenapp. Je kiest een naam, je stuurt berichten naar anderen en je leest je inbox. De app werkt, maar is nog helemaal niet veilig. Doorheen het semester maken jullie ze beter: een pipeline en een WAF, cryptografie, inloggen, autorisatie en geheimenbeheer.

> **Let op:** deze app bevat bewust zwakke plekken. Gebruik ze enkel in je eigen labomgeving en nooit met echte gegevens.

## Starten

Je hebt enkel Docker nodig, met de compose plugin. De app draait achter BunkerWeb op HTTPS, met Keycloak als identity provider en OpenFGA als policy decision point (PDP).

```bash
git clone <jouw repo>
cd <jouw repo>
cp .env.example .env    # en vul alle waarden in
docker compose up -d --build
```

Surf daarna naar `https://<SERVER_NAME>`. Je wordt doorgestuurd naar Keycloak om in te loggen.

Gebruikers maak je aan in Keycloak. De admin console is bewust niet publiek bereikbaar, dus dat gaat met `kcadm.sh` in de container (zie hieronder). Een ontvanger moet minstens één keer ingelogd hebben voor je hem een bericht kan sturen.

```bash
docker compose exec keycloak /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080/auth --realm master --user admin
docker compose exec keycloak /opt/keycloak/bin/kcadm.sh create users -r unbreakable \
  -s username=robbe -s enabled=true
docker compose exec keycloak /opt/keycloak/bin/kcadm.sh set-password -r unbreakable \
  --username robbe --temporary
```

Stoppen doe je met `docker compose down`. Gebruik geen `docker compose down -v`: dat wist ook de databanken van Keycloak en OpenFGA en je certificaten.

Leeft de app? `curl https://<SERVER_NAME>/health` geeft `ok`.

## Opbouw

De app bestaat uit twee delen in één container: een single page app (SPA) die in je browser draait, en een API op de server. De SPA praat met de API in JSON. Open de developer tools van je browser (tabblad Network) om te zien wat er over en weer gaat.

```
docker-compose.yml          BunkerWeb, de app, Keycloak, OpenFGA en hun databanken
.env.example                welke geheimen er in .env moeten
authz/
  model.fga                 het autorisatiemodel (ReBAC) voor OpenFGA
  model.fga.yaml            tests voor het model (fga model test)
keycloak/
  unbreakable-realm.json    de realm en de client van de SPA, geïmporteerd bij de eerste start
app/
  Program.cs                de API: tokencontrole en vragen aan de PDP
  Authz/Authorizer.cs       de enige plek die met OpenFGA praat
  Authz/model.json          model.fga in JSON, de app zet dit bij het opstarten in OpenFGA
  Models/Message.cs         een bericht
  Data/                     databanktoegang (Entity Framework Core)
  wwwroot/                  de SPA
    index.html
    js/app.js               de schermen
    js/auth.js              inloggen via Keycloak (authorization code flow met PKCE)
    js/api.js               alle calls naar de API, met het access token
    js/crypto.js            versleutelen (modulo 37) en HMAC, enkel in de browser
    lib/                    Bootstrap, jQuery en oidc-client-ts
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
| GET | `/api/users` | namen van wie je berichten stuurde of ontving |
| GET | `/api/messages` | je inbox, optioneel `?from=<naam>` |
| GET | `/api/messages/sent` | wat je verstuurde (enkel aan wie en wanneer) |
| GET | `/api/messages/{id}` | één bericht |
| POST | `/api/messages` | bericht versturen |
| DELETE | `/api/messages/{id}` | bericht verwijderen |
| GET | `/api/messages/export` | je inbox als JSON |

Elk verzoek naar `/api` heeft een access token van Keycloak nodig in de header `Authorization: Bearer`. De API haalt de gebruiker uit de claim `sub`. Of je een bericht mag lezen of verwijderen, vraagt de API bij elk verzoek aan OpenFGA: enkel de ontvanger leest, enkel de afzender verwijdert.

Technologie: ASP.NET Core minimal API op .NET 10, Entity Framework Core met PostgreSQL 17, en vanilla JavaScript met Bootstrap, zonder build stap.

### Versleuteling

De browser versleutelt elk bericht met een one-time pad in modulo 37 (A-Z, 0-9 en `_` voor een spatie) en berekent een HMAC SHA256 over het regelnummer en de ciphertext. De server krijgt enkel de ciphertext, het regelnummer en de MAC.

Het codeboek en de HMAC-sleutel wissel je vooraf uit, buiten de app. Ze horen niet op de server en niet in deze repo. Elke regel gebruik je maar één keer. Web Crypto werkt enkel via HTTPS of op localhost.

## Herkomst

Gebaseerd op [websec-vulnerable-dotnetcore](https://github.com/Splynter-Security/websec-vulnerable-dotnetcore), omgebouwd tot een berichtenapp met een SPA en een API, en bijgewerkt naar .NET 10.
