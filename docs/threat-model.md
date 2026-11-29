# Threat model van Unbreakable

**Team:** Robbe Augustyns en Nathan Cordier · **Stand:** na opdracht 4 (identity en autorisatie)

Dit document beschrijft de app zoals ze nu draait. Maatregelen die nog niet gebouwd zijn, zoals OpenBao en centrale logging, staan bij de dreigingen met de opdracht waarin ze komen.

De T-nummers (dreigingen) en F-nummers (flows) zijn dezelfde in de tekst en op beide afbeeldingen. Nieuw in opdracht 4: Keycloak, OpenFGA en hun databanken, de flows F12 tot F17 en de dreigingen T24 tot T33. T1 en T10 zijn nu gemitigeerd.

---

## 1. Architectuur

![Architectuur van Unbreakable](architectuur.png)

### Componenten

| Component | Wat het doet |
|---|---|
| Browser van de verzender | Voert de SPA uit. Logt in via Keycloak (`auth.js`), versleutelt het bericht in modulo 37 en berekent de HMAC SHA256 (`crypto.js`). |
| Browser van de ontvanger | Logt in via Keycloak, controleert de MAC met `crypto.subtle.verify` en ontsleutelt pas daarna. |
| Codeboek en HMAC-sleutel | 50 regels van 40 tekens (A-Z, 0-9, `_`) en één aparte HMAC-sleutel. Elke partij heeft een kopie buiten de app. |
| BunkerWeb 1.6 | WAF en reverse proxy. Enige container die van buitenaf bereikbaar is (poort 80 en 443). Regelt TLS met Let's Encrypt en ModSecurity. Stuurt `/` naar de app en alleen `/auth/realms/unbreakable/` en `/auth/resources/` naar Keycloak. |
| BunkerWeb scheduler | Beheert de configuratie en de certificaten van BunkerWeb. |
| App container | ASP.NET Core op .NET 10. Levert de statische SPA en de API op poort 8080, alleen intern bereikbaar. Controleert het access token (PEP) en vraagt bij elk verzoek op een bericht aan OpenFGA of het mag. |
| PostgreSQL 17 (`db`) | Tabel `Messages` met `Sender` en `Recipient` (het Keycloak-id `sub`), `Ciphertext`, `KeyLine`, `Mac` en `SentAt`. Tabel `Users` koppelt `sub` aan de gebruikersnaam, alleen om namen te tonen. |
| Keycloak 26.8.2 | Identity provider. Realm `unbreakable` met de public client `unbreakable-spa` (authorization code flow, PKCE S256 verplicht). Geeft access tokens met audience `unbreakable-api`. |
| PostgreSQL 17 (`keycloak-db`) | Gebruikers, wachtwoordhashes, sessies en de configuratie van Keycloak. Eigen netwerk `keycloak-net`. |
| OpenFGA v1.23.0 | Policy decision point (PDP). Bewaart het autorisatiemodel en de relatietuples, en beantwoordt Check en ListObjects. Alleen bereikbaar voor de app, met een preshared key. |
| PostgreSQL 17 (`openfga-db`) | De tuples en het model van OpenFGA. Eigen netwerk `openfga-db-net`. `openfga-migrate` maakt het schema aan bij elke start. |
| `.env` | Databankgegevens, `SERVER_NAME`, de wachtwoorden van Keycloak en OpenFGA en de preshared key van OpenFGA. Alleen op de server. |
| Self-hosted runner | GitHub Actions-runner op de server, onder de gebruiker `runner`. Rolt de app uit na een geslaagde pipeline. |
| GitHub | Publieke repository en de security pipeline (Gitleaks, Trivy, Semgrep). |

### Flows

| Flow | Van → naar | Protocol | Wat gaat er over | Authenticatie |
|---|---|---|---|---|
| F1 | Gebruiker → SPA | lokaal in de browser | bericht, sleutel, HMAC-sleutel | geen |
| F2 | Browser ↔ BunkerWeb | HTTPS 443 | SPA-code; ciphertext, regelnummer, MAC | access token van Keycloak in `Authorization: Bearer` |
| F3 | BunkerWeb → App | HTTP 8080, netwerk `bw-services` | zelfde als F2 | access token, gecontroleerd door de app |
| F4 | App → PostgreSQL | SQL over TCP 5432, netwerk `db-net` | rijen uit `Messages` en `Users` | wachtwoord uit `.env` |
| F5 | Verzender ↔ ontvanger | buiten de app | codeboek en HMAC-sleutel | persoonlijk contact |
| F6 | Developer → GitHub | git push | broncode | GitHub-account |
| F7 | Repository → pipeline | GitHub Actions | broncode | binnen GitHub |
| F8 | GitHub → runner | HTTPS 443, uitgaand vanaf de server | deploy-job, alleen bij een push op `main` | registratietoken van de runner |
| F9 | Runner → Docker | lokale socket | `git pull` en `docker compose up -d --build` | gebruiker `runner` in de groep `docker` |
| F10 | Developer of beheerder → server | SSH 22 via een IPv4-jumphost | beheer | SSH-sleutel |
| F11 | Scheduler → BunkerWeb | API, netwerk `bw-universe` | configuratie en certificaten | IP-whitelist |
| F12 | Browser ↔ BunkerWeb ↔ Keycloak | HTTPS 443, daarna HTTP 8080 op `bw-services` | loginpagina, authorization code, tokens (code flow met PKCE) | gebruikersnaam en wachtwoord; PKCE-verifier |
| F13 | App → Keycloak | HTTP 8080, netwerk `bw-services` | discovery en publieke sleutels (JWKS) | geen, het zijn publieke gegevens |
| F14 | App → OpenFGA | HTTP 8080, netwerk `openfga-net` | Check, ListObjects, tuples schrijven en verwijderen | preshared key uit `.env` |
| F15 | Keycloak → `keycloak-db` | JDBC 5432, netwerk `keycloak-net` | gebruikers, sessies, configuratie | wachtwoord uit `.env` |
| F16 | OpenFGA → `openfga-db` | SQL 5432, netwerk `openfga-db-net` | tuples en model | wachtwoord uit `.env` |
| F17 | Beheerder → Keycloak | `docker compose exec` + `kcadm.sh`, via F10 | gebruikers aanmaken, wachtwoorden zetten | admin van realm `master` |

### Vertrouwensgrenzen

- **Apparaat van de gebruiker.** Hier staat het bericht in leesbare vorm, worden de sleutels ingetypt en staan de tokens in het geheugen. Wat de SPA controleert, kan een gebruiker omzeilen. Daarom beslist de server over toegang, niet de SPA.
- **Buiten de app.** Het codeboek en de HMAC-sleutel komen nooit op de server en nooit in git. `codeboek*` staat in `.gitignore`.
- **Server.** De beheerder heeft volledige toegang tot de containers, de databanken, Keycloak, OpenFGA en de logs.
- **Docker-netwerken.** Alleen BunkerWeb staat open naar buiten. Keycloak zit in `bw-services` (BunkerWeb en de app moeten het bereiken) en praat met zijn databank over `keycloak-net`. OpenFGA zit enkel in `openfga-net` met de app, en in `openfga-db-net` met zijn databank. De databank van de app zit in `db-net`.
- **GitHub.** Derde partij. De repository is publiek.

---

## 2. Versleuteling en sleutels

1. Verzender en ontvanger maken vooraf een codeboek met `tr -dc 'A-Z0-9_' < /dev/urandom | fold -w 40 | head -n 50 | nl` en een HMAC-sleutel, bijvoorbeeld met `openssl rand -hex 32`. Ze wisselen beide uit buiten de app (F5). Ze spreken af wie de even en wie de oneven regels gebruikt.
2. De verzender typt het bericht, een ongebruikt regelnummer, de sleutel van die regel en de HMAC-sleutel in (F1).
3. De browser rekent per teken `(bericht + sleutel) mod 37` en berekent `HMAC-SHA256(HMAC-sleutel, "regelnummer:ciphertext")`.
4. Alleen de ontvanger, de ciphertext, het regelnummer en de MAC gaan naar de API (F2, F3) en de databank (F4).
5. De ontvanger zoekt het regelnummer op in het eigen codeboek en typt de sleutel en de HMAC-sleutel in. De browser controleert eerst de MAC met `crypto.subtle.verify`. Alleen bij een geldige MAC rekent hij `(ciphertext - sleutel) mod 37`.

De MAC is nodig omdat een one-time pad alleen vertrouwelijkheid geeft, geen integriteit. Wie het bericht kent, kan de ciphertext zo aanpassen dat de ontvanger een ander bericht leest. Het regelnummer zit mee in de MAC, zodat ook een gewijzigd nummer opvalt.

---

## 3. Authenticatie en autorisatie

![Inloggen met de authorization code flow en PKCE](login-flow.png)

1. **Inloggen (F12).** De SPA stuurt de browser naar Keycloak met een `code_challenge` (SHA-256 van een willekeurige verifier). Na het inloggen komt de browser terug met een eenmalige code. De SPA wisselt die code samen met de verifier in voor een access token, een ID token en een refresh token. Zonder de verifier is een onderschepte code waardeloos.
2. **Tokens.** De tokens staan alleen in het geheugen van de SPA, niet in `localStorage`. Het access token is 5 minuten geldig en wordt vernieuwd met het refresh token. Elk refresh token is maar één keer bruikbaar.
3. **Token controleren (F3, F13).** De app aanvaardt een token alleen als de handtekening klopt met een publieke sleutel van Keycloak (alleen RS256), en als `iss` de realm `unbreakable` is, `aud` `unbreakable-api` bevat, `exp` en `nbf` kloppen, `azp` `unbreakable-spa` is en `typ` `Bearer` is. De gebruiker is de claim `sub`.
4. **Autorisatie (F14).** De app vraagt bij elk verzoek op een bericht aan OpenFGA of het mag.

![Een verzoek op een bericht: de API vraagt het aan OpenFGA](autorisatie-flow.png)

Het model (`authz/model.fga`):

```
type user
type message
  relations
    define sender: [user]
    define recipient: [user]
    define can_read: recipient
    define can_delete: sender
```

| Verzoek | Vraag aan OpenFGA |
|---|---|
| `GET /api/messages/{id}` | Check `user:<sub>` `can_read` `message:<id>` |
| `DELETE /api/messages/{id}` | Check `user:<sub>` `can_delete` `message:<id>` |
| `GET /api/messages` (inbox, zoeken met `?from=`) en `/export` | ListObjects `user:<sub>` `can_read` type `message` |
| `GET /api/messages/sent` | ListObjects `user:<sub>` `can_delete` type `message` |
| `POST /api/messages` | schrijft `user:<afzender> sender message:<id>` en `user:<ontvanger> recipient message:<id>` |

Weigert OpenFGA, dan geeft de API 403. Is OpenFGA onbereikbaar, dan geeft de API 503 (fail closed).

---

## 4. Data stores

| Data store | Wat zit erin | Versleuteld? |
|---|---|---|
| Codeboek (bij elke partij) | sleutels per regelnummer | nee, tenzij de partij het zelf beschermt |
| HMAC-sleutel (bij elke partij) | gedeelde sleutel voor de MAC | nee, tenzij de partij ze zelf beschermt |
| Geheugen van de browser | bericht en sleutels tijdens versturen of lezen; access, ID en refresh token | nee |
| `localStorage` van de browser | alleen tijdens de redirect naar Keycloak: `state` en de PKCE-verifier, daarna gewist | nee |
| PostgreSQL `db`: `Ciphertext` | het bericht | ja, one-time pad in modulo 37 |
| PostgreSQL `db`: `Mac` | HMAC SHA256 | niet nodig, zonder sleutel niet na te maken |
| PostgreSQL `db`: `KeyLine`, `Sender`, `Recipient`, `SentAt` | metadata; afzender en ontvanger als `sub` | nee |
| PostgreSQL `db`: `Users` | `sub` en gebruikersnaam | nee |
| PostgreSQL `keycloak-db` | gebruikers, e-mailadressen, wachtwoordhashes, sessies | alleen de wachtwoorden, als hash |
| PostgreSQL `openfga-db` | tuples: wie stuurde welk bericht naar wie | nee |
| `.env` op de server | wachtwoorden van de drie databanken, het admin-wachtwoord van Keycloak, de preshared key van OpenFGA | nee (opdracht 6) |
| `app/appsettings.json` in de repo | databankwachtwoord en API-key van de starter app | nee, en publiek (T8) |
| Logs van Docker en BunkerWeb, volume `bw-storage` | verzoeken, IP-adressen, certificaten | nee |
| GitHub repository | broncode, realm-configuratie, autorisatiemodel; geen geheimen van opdracht 4 | nee, publiek |

### Waar staan de leesbare berichten?

Alleen in de browser van de verzender (in het invoerveld, tijdens het versleutelen) en van de ontvanger (op het scherm, na het ontsleutelen). De app bewaart ze nergens en stuurt ze niet door. De autorisatie verandert daar niets aan: ze bepaalt wie welke ciphertext en metadata krijgt.

### Wat kan de beheerder van de server nog?

| Ziet niet | Ziet wel | Kan wel |
|---|---|---|
| de inhoud van een bericht | wie met wie communiceert, wanneer en hoe vaak, in `db` en in `openfga-db` | een rij wijzigen: opgemerkt bij ciphertext en regelnummer (T3), niet bij de afzender (T20) |
| de sleutels uit het codeboek | de lengte van elk bericht | een rij kopiëren (T21) of verwijderen (T22) |
| de HMAC-sleutel | welke regel gebruikt is, en dus ook hergebruik van een regel (T14) | de JavaScript aanpassen die naar de browser gaat en zo sleutels of tokens stelen (T18) |
| wachtwoorden van gebruikers (alleen hashes) | IP-adressen in de logs | logs wissen (T5) |
| | | zichzelf een account geven in Keycloak of tuples schrijven in OpenFGA (T28, T29) en zo ciphertext opvragen, maar niet ontsleutelen |

---

## 5. Threat model

![Threat model van Unbreakable](threat-model.png)

Elke badge op de afbeelding hangt aan de component of flow die de dreiging raakt. De kleur geeft de status:

- **Groen:** gemitigeerd.
- **Oranje:** deels gemitigeerd, of afhankelijk van een manuele afspraak.
- **Rood:** open, gepland voor een volgende opdracht of aanvaard.

### Dreigingen

Formulering: een A doet B op C door D, wat leidt tot E.

| # | STRIDE | Waar | Dreiging | Maatregel | Opdracht | Status |
|---|---|---|---|---|---|---|
| T1 | Spoofing | App, F2 | Een gebruiker doet zich voor als iemand anders, doordat de API vroeger elke naam in de header `X-User` geloofde. Hij kon dan andermans berichten opvragen en verwijderen en berichten sturen onder een andere naam. | `X-User` is weg. Inloggen via Keycloak; de API haalt de gebruiker uit `sub` van een gecontroleerd access token (T26) en zet de afzender zelf. | 4 | Gemitigeerd |
| T2 | Information disclosure | F2, F12 | Een aanvaller luistert het verkeer af of doet zich voor als de server, doordat er geen TLS zou zijn. Zo zou hij berichten, code en tokens kunnen lezen of aanpassen. | HTTPS met Let's Encrypt via BunkerWeb; poort 8080 is extern dicht. Sinds opdracht 3 gaat er ook alleen ciphertext over. | 2 | Gemitigeerd |
| T3 | Tampering | PostgreSQL | Een aanvaller met toegang tot de databank wijzigt de ciphertext of het regelnummer, doordat de databank zelf niets controleert. De ontvanger zou dan een vervalst bericht lezen. | HMAC SHA256 over regelnummer en ciphertext, gecontroleerd met `verify` vóór het ontsleutelen | 3 | Gemitigeerd |
| T4 | Tampering | Pipeline | Een aanvaller verstopt kwaadaardige code in een dependency, of er komt onveilige code in de repo, doordat niets dat controleert. Dat kan leiden tot overname van de app. | Gitleaks, Trivy en Semgrep in de pipeline; deploy alleen na geslaagde scans. CVE-2024-21907 (Newtonsoft.Json 12.0.1) is als baseline aanvaard in `.trivyignore`. Images van Keycloak en OpenFGA staan op een vaste versie. | 2 | Gemitigeerd |
| T5 | Repudiation | Logs | Een beheerder wist of wijzigt logs, doordat ze alleen lokaal op dezelfde server staan. Zo kan hij zijn acties ontkennen. Ook de events van Keycloak (logins, beheer) en de beslissingen van OpenFGA worden niet centraal bewaard. | Centrale, append-only logging; events van Keycloak aanzetten | 6 | Open |
| T6 | Repudiation | App | Een verzender ontkent een bericht te hebben gestuurd, doordat beide partijen dezelfde HMAC-sleutel hebben en dus allebei een geldige MAC kunnen maken. Er is dan geen bewijs. Het token bewijst wel wie de API aanriep, maar niet wie de inhoud maakte. | Digitale handtekening met een private sleutel van de verzender. HMAC geeft integriteit, geen onweerlegbaarheid. | later | Open |
| T7 | Information disclosure | PostgreSQL | Een beheerder of aanvaller met toegang tot de databank leest alle berichten, doordat ze onversleuteld bewaard worden. Dat leidt tot verlies van vertrouwelijkheid. | One-time pad in modulo 37 in de browser; de server krijgt nooit bericht of sleutel. Geldt zolang T15 en T18 niet gebeuren. | 3 | Gemitigeerd |
| T8 | Information disclosure | Config, repository | Iemand leest het databankwachtwoord en een API-key in `app/appsettings.json`, doordat die in de publieke repo staan, en de gegevens in `.env`, doordat dat bestand leesbaar op de server staat. Sinds opdracht 4 staan daar ook het admin-wachtwoord van Keycloak en de preshared key van OpenFGA in. Dat kan leiden tot toegang tot de databanken, Keycloak en de PDP. | Geheimen in een secrets manager (OpenBao); geheimen uit de repo en de git-historiek halen en vervangen. Tot dan: `.env` alleen leesbaar voor `runner` (`chmod 600`). | 6 | Open |
| T9 | Denial of service | BunkerWeb, F2 | Een aanvaller overspoelt de app of de loginpagina met requests, doordat er geen limiet is. De app wordt dan onbeschikbaar. | Rate limiting en bad behavior van BunkerWeb met de standaardinstellingen; `restart: unless-stopped` | 2 | Deels |
| T10 | Elevation of privilege | App | Een gebruiker vraagt of verwijdert een bericht met het id van iemand anders via `/api/messages/{id}`, doordat er geen autorisatie per bericht was (IDOR). | Elk verzoek op een bericht gaat langs OpenFGA: Check voor lezen en verwijderen, ListObjects voor inbox, zoeken en export. Getest met curl: alleen de ontvanger krijgt 200. | 4 | Gemitigeerd |
| T11 | Elevation of privilege | Runner | Een aanvaller laat via een pull request code uitvoeren op de self-hosted runner, doordat de repo publiek is. Dat leidt tot code op de server. | Deploy-job alleen bij een push op `main` en alleen na geslaagde scans; runner onder een eigen gebruiker. De gebruiker zit wel in de groep `docker`. | 2 | Gemitigeerd |
| T12 | Elevation of privilege | BunkerWeb | Een aanvaller omzeilt ModSecurity met een verdoken payload, doordat een WAF op patronen werkt. De aanval bereikt dan de app of Keycloak. | Defense in depth: data uit de API wordt geëscaped, de API controleert elk token en vraagt elke toegang aan de PDP. De zoekfunctie met SQL-injectie is in opdracht 3 verwijderd. | 2 en 3 | Deels |
| T13 | Elevation of privilege | App container | Een aanvaller die code uitvoert in de app krijgt rootrechten in de container, doordat de `Dockerfile` geen `USER` instelt. Dat maakt een uitbraak naar de host makkelijker. | `USER` zonder rootrechten in de `Dockerfile`. Staat als baseline in `.semgrepignore`. | nog te plannen | Open |
| T14 | Information disclosure | Codeboek | Een gebruiker versleutelt twee berichten met dezelfde regel, doordat de app regels niet bijhoudt. Dan lekt het verschil tussen beide berichten. | Gebruikte regels doorstrepen; afspraak over even en oneven regels | 3 | Manueel |
| T15 | Information disclosure | Codeboek | Een aanvaller steelt een kopie van het codeboek, doordat het onbeschermd bewaard wordt. Hij kan dan alle berichten lezen die ermee versleuteld zijn. | Offline en veilig bewaren; gebruikte regels vernietigen; nooit op de server of in git | 3 | Manueel |
| T16 | Spoofing | HMAC-sleutel | Een aanvaller die de HMAC-sleutel kent, maakt een geldige MAC over een aangepaste ciphertext, doordat dezelfde sleutel hergebruikt wordt. Een vervalst bericht doorstaat dan de controle. | Veilig bewaren; bij een vermoeden van een lek een nieuwe sleutel uitwisselen | 3 | Manueel |
| T17 | Information disclosure | Codeboek | Een aanvaller voorspelt sleutels, doordat ze met een zwakke generator gemaakt zijn, zoals `Math.random`. Hij kan dan berichten ontsleutelen. | Sleutels maken met `/dev/urandom` | 3 | Manueel |
| T18 | Tampering | App, F2, SPA | Een beheerder of een aanvaller op de server past de JavaScript aan, doordat de browser de code van de server uitvoert. Zo kan hij berichten, sleutels en tokens stelen bij het intypen. | Toegang tot de server en de pipeline beperken. Een echte oplossing vraagt code die niet van dezelfde server komt, zoals een aparte client. | later | Open |
| T19 | Information disclosure | SPA | Een aanvaller injecteert script in de SPA, doordat data uit de API in de pagina komt. Het script steelt dan sleutels uit de invoervelden of het access token. | Alle data uit de API via `escapeHtml` of `textContent`; de `.html()`-aanroep van de zoekfunctie is weg. Een strikte Content Security Policy kan nog. | 3 | Deels |
| T20 | Spoofing | PostgreSQL, App | Een aanvaller wijzigt de afzender van een bericht, doordat de MAC de afzender niet dekt. De ontvanger ziet dan een bericht met een valse afzender. | Via de API kan het niet meer: de afzender komt uit het token (T1). Via de databank wel, al staat de echte afzender ook als tuple in OpenFGA. Afzender en ontvanger mee in de MAC opnemen kan nog. | 4 | Deels |
| T21 | Spoofing | PostgreSQL | Een aanvaller kopieert een bestaande rij, doordat de MAC van een kopie geldig blijft. Een oud bericht wordt dan opnieuw afgeleverd. Een kopie zonder tuples is sinds opdracht 4 voor niemand zichtbaar. | Regelnummer zit in de MAC; de ontvanger ziet in het codeboek dat de regel al gebruikt is | 3 | Manueel |
| T22 | Denial of service | PostgreSQL | Een beheerder verwijdert een rij, doordat een MAC alleen bestaande berichten beschermt. Het bericht komt dan nooit aan. Een gewone gebruiker kan sinds opdracht 4 alleen zijn eigen verzonden berichten verwijderen. | Regelnummers opvolgen tussen beide partijen: een ontbrekend nummer valt op | later | Open |
| T23 | Information disclosure | PostgreSQL, OpenFGA | Een beheerder analyseert de metadata, doordat afzender, ontvanger, tijdstip, regelnummer en lengte niet versleuteld zijn. De tuples in OpenFGA bevatten dezelfde relaties. Hij leert zo wie met wie praat en hoeveel. | Geen in deze opdracht | - | Aanvaard |
| T24 | Spoofing | SPA, browser | Een aanvaller steelt het access of refresh token, via XSS (T19) of aangepaste JavaScript (T18), doordat de SPA de tokens in de browser houdt. Hij handelt dan als die gebruiker zolang het token geldig is. Hij krijgt wel alleen ciphertext. | Tokens alleen in het geheugen, niet in `localStorage`; access token 5 minuten geldig; refresh token één keer bruikbaar (`revokeRefreshToken`); escaping van data uit de API. Een strikte CSP of een backend-for-frontend kan nog. | 4 | Deels |
| T25 | Spoofing | Keycloak, F12 | Een aanvaller raadt wachtwoorden of probeert gelekte wachtwoorden uit op de loginpagina, doordat inloggen alleen met een wachtwoord gebeurt. Hij neemt dan een account over. | Brute force protection in de realm (na 5 fouten oplopende wachttijd tot 15 minuten); wachtwoordbeleid van minstens 12 tekens; geen zelfregistratie; rate limiting van BunkerWeb. MFA kan nog. | 4 | Deels |
| T26 | Spoofing | App, F3 | Een aanvaller laat de API een vals of verkeerd token aanvaarden, zoals een token zonder handtekening (`alg: none`), een verlopen token, een ID token of een token voor een andere client. Hij krijgt dan toegang onder een andere naam. | De API controleert de handtekening met de JWKS van Keycloak (alleen RS256), `iss`, `aud` (`unbreakable-api`), `exp` en `nbf`, `azp` (`unbreakable-spa`) en `typ` (`Bearer`). | 4 | Gemitigeerd |
| T27 | Spoofing | Keycloak, F12 | Een aanvaller onderschept de authorization code of laat Keycloak de code naar zijn eigen site sturen via een aangepaste `redirect_uri`. Hij wisselt de code dan in voor tokens. | PKCE met S256 verplicht in de client; exacte redirect URI `https://<server>/`; `state`; implicit flow en direct access grants staan uit. | 4 | Gemitigeerd |
| T28 | Elevation of privilege | Keycloak | Een aanvaller neemt de identity provider over via de admin console of de realm `master`. Hij kan dan accounts aanmaken of overnemen en zo als elke gebruiker inloggen. | BunkerWeb stuurt alleen `/auth/realms/unbreakable/` en `/auth/resources/` door: de admin console en `master` zijn niet publiek. Beheer gebeurt met `kcadm.sh` in de container (vereist SSH en de groep `docker`). Sterk admin-wachtwoord in `.env`. De tijdelijke bootstrap-admin is nog niet vervangen. | 4 | Deels |
| T29 | Tampering | OpenFGA | Een aanvaller of beheerder schrijft of verwijdert tuples in OpenFGA of in `openfga-db`, doordat de PDP alle beslissingen op die tuples baseert. Hij geeft zichzelf zo leesrecht op andermans berichten, of neemt dat recht af. | OpenFGA staat alleen in `openfga-net` met de app; preshared key; playground uit; eigen databank in `openfga-db-net`. De sleutel staat wel in `.env` (T8). De inhoud blijft versleuteld (T7). | 4 | Deels |
| T30 | Denial of service | Keycloak, OpenFGA | Keycloak of OpenFGA valt uit, doordat de app voor elk verzoek van beide afhangt. Niemand kan dan inloggen of berichten zien. | Bewuste keuze voor fail closed: de API geeft 503 en laat niets door. `restart: unless-stopped`; de app wacht bij het opstarten op OpenFGA. Vertrouwelijkheid gaat hier voor beschikbaarheid. | 4 | Aanvaard |
| T31 | Tampering | App, OpenFGA | Het bericht en de tuples raken niet in sync, doordat de API naar twee systemen schrijft (dual write). Zo bestaat er een bericht zonder tuples of tuples zonder bericht. | Mislukt het schrijven van de tuples, dan verwijdert de API het bericht weer. Een bericht zonder tuples is voor niemand zichtbaar (fail closed). Ids worden niet hergebruikt, dus oude tuples wijzen nooit naar een nieuw bericht. | 4 | Deels |
| T32 | Information disclosure | App | Een ingelogde gebruiker test gebruikersnamen bij het versturen, doordat de API "Onbekende ontvanger" antwoordt. Hij leert zo welke journalisten de app gebruiken. | `/api/users` toont alleen nog wie je berichten stuurde of ontving, niet meer iedereen. Raden blijft mogelijk voor wie een account heeft; geen zelfregistratie. | 4 | Deels |
| T33 | Elevation of privilege | App, Keycloak | Een nieuwe gebruiker krijgt de rechten van een oude, doordat de API een veranderlijke claim als id zou gebruiken. Wordt `robbe` hernoemd en neemt iemand anders die naam, dan erft die de tuples. | De API gebruikt `sub` (vast en uniek) als id in de tuples en in de databank. Hernoemen staat uit in de realm. De tabel `Users` dient alleen om namen te tonen; een oude koppeling met dezelfde naam valt weg. | 4 | Gemitigeerd |
