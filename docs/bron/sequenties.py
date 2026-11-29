# Genereert docs/login-flow.png en docs/autorisatie-flow.png met matplotlib.
# Vereist: pip install matplotlib. Uitvoeren vanuit eender welke map:
#   python docs/bron/sequenties.py

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

DOCS = Path(__file__).resolve().parent.parent

TEKST = "#1f2933"
GRIJS = "#52606d"
LIJN = "#9fb3c8"
KLEUREN = {
    "browser": "#2f6fb0",
    "keycloak": "#b7472a",
    "app": "#1f7a8c",
    "openfga": "#2b7a3d",
    "db": "#9c6500",
}


def sequentie(naam, titel, ondertitel, deelnemers, stappen):
    """Tekent een sequentiediagram.

    deelnemers: lijst van (sleutel, titel, ondertitel)
    stappen: lijst van tuples:
      ("bericht", van, naar, tekst[, stippel])
      ("notitie", bij, tekst)
      ("sectie", tekst)
    """
    breedte = 3.6 * len(deelnemers)
    hoogte = 1.5 + 0.62 * len(stappen)
    fig, ax = plt.subplots(figsize=(breedte, hoogte), dpi=150)
    ax.set_xlim(0, len(deelnemers))
    ax.set_ylim(-len(stappen) - 0.6, 1.95)
    ax.axis("off")

    x = {sleutel: i + 0.5 for i, (sleutel, _, _) in enumerate(deelnemers)}

    ax.text(len(deelnemers) / 2, 1.72, titel, ha="center", va="center", fontsize=15, fontweight="bold", color=TEKST)
    ax.text(len(deelnemers) / 2, 1.40, ondertitel, ha="center", va="center", fontsize=9, color=GRIJS)

    for sleutel, kop, sub in deelnemers:
        kleur = KLEUREN[sleutel]
        ax.add_patch(plt.Rectangle((x[sleutel] - 0.42, 0.45), 0.84, 0.7, facecolor="white",
                                   edgecolor=kleur, linewidth=1.6, joinstyle="round"))
        ax.text(x[sleutel], 0.9, kop, ha="center", va="center", fontsize=10, fontweight="bold", color=TEKST)
        ax.text(x[sleutel], 0.62, sub, ha="center", va="center", fontsize=7.5, color=GRIJS)
        ax.plot([x[sleutel], x[sleutel]], [0.45, -len(stappen) - 0.4], color=LIJN, linewidth=1.2,
                linestyle=(0, (4, 3)), zorder=0)

    for i, stap in enumerate(stappen):
        y = -i - 0.25
        soort = stap[0]
        if soort == "bericht":
            _, van, naar, tekst, *rest = stap
            stippel = bool(rest and rest[0])
            kleur = KLEUREN[van]
            ax.annotate("", xy=(x[naar], y), xytext=(x[van], y),
                        arrowprops=dict(arrowstyle="-|>", color=kleur, linewidth=1.4,
                                        linestyle="--" if stippel else "-", shrinkA=0, shrinkB=0))
            midden = (x[van] + x[naar]) / 2
            ax.text(midden, y + 0.12, tekst, ha="center", va="bottom", fontsize=8, color=TEKST,
                    bbox=dict(facecolor="white", edgecolor="none", pad=0.6))
        elif soort == "notitie":
            _, bij, tekst = stap
            ax.text(x[bij], y, tekst, ha="center", va="center", fontsize=7.8, color=TEKST,
                    bbox=dict(boxstyle="round,pad=0.35", facecolor="#fffaf0", edgecolor="#e0b04f"))
        elif soort == "sectie":
            _, tekst = stap
            ax.plot([0.05, len(deelnemers) - 0.05], [y, y], color="#829ab1", linewidth=0.8)
            ax.text(0.08, y + 0.08, tekst, ha="left", va="bottom", fontsize=8.5, fontweight="bold",
                    color="#334e68")

    fig.tight_layout()
    fig.savefig(DOCS / f"{naam}.png", facecolor="white")
    plt.close(fig)
    print(f"{naam}.png gemaakt")


LOGIN = dict(
    naam="login-flow",
    titel="Inloggen: authorization code flow met PKCE",
    ondertitel="Keycloak staat achter BunkerWeb op https://<server>/auth · tokens blijven in het geheugen van de SPA",
    deelnemers=[
        ("browser", "SPA in de browser", "auth.js (oidc-client-ts)"),
        ("keycloak", "Keycloak", "realm unbreakable"),
        ("app", "API", "ASP.NET Core (PEP)"),
    ],
    stappen=[
        ("notitie", "browser", "maakt code_verifier (willekeurig), state\ncode_challenge = SHA-256(code_verifier)"),
        ("bericht", "browser", "keycloak", "GET /auth: client_id, redirect_uri, code_challenge (S256), state"),
        ("notitie", "keycloak", "loginpagina: gebruikersnaam + wachtwoord\nbrute force protection, wachtwoordbeleid"),
        ("bericht", "keycloak", "browser", "302 naar https://<server>/?code=...&state=...", True),
        ("notitie", "browser", "controleert state"),
        ("bericht", "browser", "keycloak", "POST /token: code + code_verifier"),
        ("notitie", "keycloak", "SHA-256(code_verifier) == code_challenge ?\nexacte redirect URI, code eenmalig"),
        ("bericht", "keycloak", "browser", "access token (aud unbreakable-api, 5 min), ID token, refresh token", True),
        ("bericht", "browser", "app", "GET /api/messages · Authorization: Bearer <access token>"),
        ("bericht", "app", "keycloak", "JWKS ophalen (intern, één keer, gecachet)"),
        ("notitie", "app", "handtekening (RS256), iss, aud, exp, nbf,\nazp, typ  →  gebruiker = sub"),
    ],
)

AUTORISATIE = dict(
    naam="autorisatie-flow",
    titel="Autorisatie: de API vraagt het aan OpenFGA",
    ondertitel="in de code van de API staan geen regels · de regels staan in het model in OpenFGA",
    deelnemers=[
        ("browser", "SPA", "met access token"),
        ("app", "API (PEP)", "Authorizer.cs"),
        ("openfga", "OpenFGA (PDP)", "model + tuples"),
        ("db", "PostgreSQL", "Messages, Users"),
    ],
    stappen=[
        ("sectie", "Bericht versturen"),
        ("bericht", "browser", "app", "POST /api/messages: ontvanger, ciphertext, regel, MAC"),
        ("bericht", "app", "db", "INSERT (afzender = sub uit het token)  →  id 7"),
        ("bericht", "app", "openfga", "Write: user:<afzender> sender message:7, user:<ontvanger> recipient message:7"),
        ("bericht", "app", "browser", "201 Created", True),
        ("sectie", "Eén bericht lezen of verwijderen"),
        ("bericht", "browser", "app", "GET /api/messages/7"),
        ("bericht", "app", "openfga", "Check user:<sub> can_read message:7"),
        ("bericht", "openfga", "app", "allowed: true of false", True),
        ("notitie", "app", "false → 403 (zonder de databank te raken)\nPDP onbereikbaar → 503 (fail closed)"),
        ("bericht", "app", "db", "true → SELECT bericht 7"),
        ("bericht", "app", "browser", "200: ciphertext, regel, MAC", True),
        ("sectie", "Inbox, zoeken en export"),
        ("bericht", "browser", "app", "GET /api/messages?from=nathan"),
        ("bericht", "app", "openfga", "ListObjects user:<sub> can_read type message"),
        ("bericht", "openfga", "app", "[message:7, message:9]", True),
        ("bericht", "app", "db", "WHERE Id IN (7, 9) AND Sender = sub van nathan"),
        ("bericht", "app", "browser", "200: lijst", True),
    ],
)

if __name__ == "__main__":
    sequentie(**LOGIN)
    sequentie(**AUTORISATIE)
