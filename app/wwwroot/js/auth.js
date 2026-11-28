// Inloggen via Keycloak met OIDC: authorization code flow met PKCE (oidc-client-ts).
// Keycloak draait op dezelfde origin onder /auth, achter BunkerWeb.

const { UserManager, WebStorageStateStore, InMemoryWebStorage } = window.oidc;

const manager = new UserManager({
    authority: location.origin + '/auth/realms/unbreakable',
    client_id: 'unbreakable-spa',
    redirect_uri: location.origin + '/',
    post_logout_redirect_uri: location.origin + '/',
    response_type: 'code',
    scope: 'openid profile',
    // De tokens blijven enkel in het geheugen, niet in localStorage of sessionStorage.
    // Na een herlaadbeurt meldt Keycloak je stil opnieuw aan zolang je sessie loopt.
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    // Het access token vervalt na 5 minuten; vernieuwen gebeurt met het refresh token.
    automaticSilentRenew: true,
    loadUserInfo: false,
});

let user = null;

manager.events.addUserLoaded((loaded) => { user = loaded; });
manager.events.addSilentRenewError(() => { user = null; });

// Aan het begin van elke paginalading: verwerk het antwoord van Keycloak, of stuur door naar Keycloak.
// Geeft de gebruiker terug, of null als de browser naar Keycloak vertrekt.
export async function initAuth() {
    const params = new URLSearchParams(location.search);

    if (params.has('error')) {
        throw new Error('Inloggen mislukt: ' + params.get('error'));
    }

    if (params.has('code') && params.has('state')) {
        user = await manager.signinRedirectCallback();
        // code en state uit de adresbalk halen, terug naar de pagina waar je was.
        const hash = (user.state && user.state.hash) || '#/inbox';
        history.replaceState(null, '', location.pathname + hash);
        return user;
    }

    await login();
    return null;
}

export function login() {
    return manager.signinRedirect({ state: { hash: location.hash || '#/inbox' } });
}

export function logout() {
    return manager.signoutRedirect();
}

export function username() {
    return user ? user.profile.preferred_username : null;
}

// Een geldig access token voor de API, indien nodig eerst vernieuwd.
export async function accessToken() {
    if (!user || user.expired) {
        try {
            user = await manager.signinSilent();
        } catch {
            await login();
            throw new Error('Je sessie is verlopen. Je wordt opnieuw aangemeld.');
        }
    }
    return user.access_token;
}
