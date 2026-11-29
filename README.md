# Unbreakable - Uitrol door Robbe Augustyns en Nathan Cordier

Project voor het vak Cyber Security Advanced aan AP Hogeschool.

Unbreakable is een berichtenapp voor journalisten. Je logt in, stuurt versleutelde berichten naar anderen en leest je inbox. De app vertrok van een bewust onveilige starter app en wordt doorheen het semester beter beveiligd.

> **Let op:** dit is een labo-omgeving. Niet alle zwakke plekken zijn al opgelost (zie [het threat model](docs/threat-model.md)). Gebruik de app niet met echte gegevens.

## Beveiliging per opdracht

| Opdracht | Wat er bijkwam |
|---|---|
| 2. Pipeline en WAF | Gitleaks, Trivy en Semgrep in GitHub Actions; deploy alleen na geslaagde scans. BunkerWeb als WAF en reverse proxy met TLS. |
| 3. Cryptografie | Berichten worden in de browser versleuteld met een one-time pad in modulo 37, met een HMAC SHA256. De server ziet alleen ciphertext. |
| 4. Identity en autorisatie | Inloggen via Keycloak (OIDC, authorization code flow met PKCE). De API controleert het access token. Wie een bericht mag lezen of verwijderen, beslist OpenFGA. |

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
# 1. aanmelden als admin (het wachtwoord is KEYCLOAK_ADMIN_PASSWORD uit .env)
docker compose exec keycloak /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080/auth --realm master --user admin
# 2. gebruiker aanmaken
docker compose exec keycloak /opt/keycloak/bin/kcadm.sh create users -r unbreakable \
  -s username=robbe -s enabled=true -s email=robbe@example.com -s emailVerified=true \
  -s firstName=Robbe -s lastName=Augustyns
# 3. tijdelijk wachtwoord (minstens 12 tekens), te wijzigen bij de eerste login
docker compose exec keycloak /opt/keycloak/bin/kcadm.sh set-password -r unbreakable \
  --username robbe --temporary
# 4. controleren
docker compose exec keycloak /opt/keycloak/bin/kcadm.sh get users -r unbreakable --fields username,enabled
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
  threat-model.md           architectuur, flows, data stores en dreigingen T1 tot T33
  architectuur.png          architectuurdiagram
  threat-model.png          threat model met de T-nummers per component
  login-flow.png            inloggen met de code flow en PKCE
  autorisatie-flow.png      hoe de API de PDP raadpleegt
  bron/diagrammen.py        maakt architectuur.png en threat-model.png (vereist Graphviz)
  bron/sequenties.py        maakt login-flow.png en autorisatie-flow.png (vereist matplotlib)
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

Fouten: `401` als het token ontbreekt of ongeldig is, `403` als OpenFGA weigert, `503` als OpenFGA onbereikbaar is (fail closed). BunkerWeb toont voor die codes zijn eigen foutpagina.

Technologie: ASP.NET Core minimal API op .NET 10, Entity Framework Core met PostgreSQL 17, en vanilla JavaScript met Bootstrap, zonder build stap.

### Inloggen en autorisatie

- **Identity provider:** Keycloak in een eigen container, achter BunkerWeb op `https://<SERVER_NAME>/auth`. Alleen de realm `unbreakable` en de statische bestanden zijn publiek; de admin console niet. De realm en de client `unbreakable-spa` staan in `keycloak/unbreakable-realm.json` en worden bij de eerste start geïmporteerd.
- **SPA:** `auth.js` logt in met de authorization code flow en PKCE (oidc-client-ts). De tokens blijven in het geheugen.
- **API (PEP):** controleert de handtekening (RS256), `iss`, `aud`, `exp`, `azp` en `typ` van het access token. De gebruiker is de claim `sub`.
- **PDP:** OpenFGA met het model uit `authz/model.fga`. Bij een nieuw bericht schrijft de API twee tuples (`sender` en `recipient`). Lezen vraagt `can_read`, verwijderen `can_delete`. Inbox, zoeken en export gebruiken ListObjects. In de code van de API staan geen autorisatieregels.

Het model testen met de [OpenFGA CLI](https://github.com/openfga/cli):

```bash
fga model test --tests authz/model.fga.yaml
```

Wijzig je `authz/model.fga`, zet het dan om naar `app/Authz/model.json` (bijvoorbeeld met `fga model transform --file authz/model.fga`). De app schrijft een gewijzigd model bij het opstarten naar OpenFGA.

De autorisatie testen met curl. Kopieer het access token uit de developer tools (header `Authorization` van een verzoek naar `/api`):

```bash
curl -i -H "Authorization: Bearer $TOKEN" https://<SERVER_NAME>/api/messages/<id>
```

Alleen de ontvanger krijgt `200`; de afzender en anderen krijgen `403`.

### Versleuteling

De browser versleutelt elk bericht met een one-time pad in modulo 37 (A-Z, 0-9 en `_` voor een spatie) en berekent een HMAC SHA256 over het regelnummer en de ciphertext. De server krijgt enkel de ciphertext, het regelnummer en de MAC.

Het codeboek en de HMAC-sleutel wissel je vooraf uit, buiten de app. Ze horen niet op de server en niet in deze repo. Elke regel gebruik je maar één keer. Web Crypto werkt enkel via HTTPS of op localhost.

## Herkomst

Gebaseerd op [websec-vulnerable-dotnetcore](https://github.com/Splynter-Security/websec-vulnerable-dotnetcore), omgebouwd tot een berichtenapp met een SPA en een API, en bijgewerkt naar .NET 10.
