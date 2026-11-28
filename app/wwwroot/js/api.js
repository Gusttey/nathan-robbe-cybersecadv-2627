// Praat met de API. Alles wat de SPA weet, komt van hier.
// Wie je bent, staat in het access token van Keycloak (header Authorization).

import { accessToken, login } from './auth.js';

async function call(method, path, body) {
    const headers = { 'Authorization': 'Bearer ' + await accessToken() };
    const options = { method, headers };

    if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        options.body = JSON.stringify(body);
    }

    const response = await fetch('/api' + path, options);

    if (response.status === 401) {
        await login();
        throw new Error('Niet aangemeld.');
    }
    if (response.status === 403) {
        throw new Error('Dit mag je niet (beslissing van de PDP).');
    }
    if (!response.ok) {
        const detail = await response.text();
        throw new Error(`${method} ${path} gaf ${response.status}${detail ? ': ' + detail : ''}`);
    }

    const type = response.headers.get('Content-Type') || '';
    return type.includes('application/json') ? response.json() : response.text();
}

export const api = {
    users: () => call('GET', '/users'),
    inbox: (from) => call('GET', '/messages' + (from ? '?from=' + encodeURIComponent(from) : '')),
    sent: () => call('GET', '/messages/sent'),
    message: (id) => call('GET', '/messages/' + id),
    send: (message) => call('POST', '/messages', message),
    remove: (id) => call('DELETE', '/messages/' + id),
    exportJson: () => call('GET', '/messages/export'),
};
