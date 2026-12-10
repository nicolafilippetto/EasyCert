// <passkey-submit> custom element: obtains a WebAuthn credential and posts it with the surrounding form.
// operation: "Create" (add to the signed-in account), "Invite" (first passkey from an invitation) or "Request" (sign in).
const supported =
    typeof navigator.credentials !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof window.PublicKeyCredential.parseCreationOptionsFromJSON === 'function' &&
    typeof window.PublicKeyCredential.parseRequestOptionsFromJSON === 'function';

// The options endpoints require the antiforgery token of the surrounding form, sent as a header.
async function post(url, form, signal) {
    const token = form.querySelector('input[name="__RequestVerificationToken"]')?.value ?? '';
    const response = await fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'RequestVerificationToken': token },
        signal,
    });
    if (!response.ok) {
        throw new Error(`The server responded with status ${response.status}.`);
    }
    return await response.json();
}

customElements.define('passkey-submit', class extends HTMLElement {
    static formAssociated = true;

    connectedCallback() {
        this.internals = this.attachInternals();
        this.operation = this.getAttribute('operation');
        this.name = this.getAttribute('name');
        this.usernameName = this.getAttribute('username-name');
        this.invite = this.getAttribute('invite');
        this.internals.form.addEventListener('submit', (event) => {
            if (event.submitter?.name === '__passkeySubmit') {
                event.preventDefault();
                this.run(false);
            }
        });
        if (supported && this.operation === 'Request') {
            PublicKeyCredential.isConditionalMediationAvailable?.().then(ok => { if (ok) { this.run(true); } });
        }
    }

    disconnectedCallback() {
        this.abort?.abort();
    }

    async credential(conditional, signal) {
        if (!supported) {
            throw new Error('This browser does not support passkeys. Please update it.');
        }
        if (this.operation === 'Create' || this.operation === 'Invite') {
            const url = this.operation === 'Invite'
                ? `/Account/InvitePasskeyCreationOptions?invite=${encodeURIComponent(this.invite)}`
                : '/Account/PasskeyCreationOptions';
            const options = PublicKeyCredential.parseCreationOptionsFromJSON(await post(url, this.internals.form, signal));
            return await navigator.credentials.create({ publicKey: options, signal });
        }
        const username = this.usernameName ? new FormData(this.internals.form).get(this.usernameName) : '';
        const options = PublicKeyCredential.parseRequestOptionsFromJSON(
            await post(`/Account/PasskeyRequestOptions?username=${encodeURIComponent(username ?? '')}`, this.internals.form, signal));
        return await navigator.credentials.get({ publicKey: options, mediation: conditional ? 'conditional' : undefined, signal });
    }

    async run(conditional) {
        this.abort?.abort();
        this.abort = new AbortController();
        const data = new FormData();
        try {
            const credential = await this.credential(conditional, this.abort.signal);
            data.append(`${this.name}.CredentialJson`, JSON.stringify(credential));
        } catch (error) {
            if (error.name === 'AbortError' || conditional) {
                return;
            }
            data.append(`${this.name}.Error`, error.name === 'NotAllowedError' ? 'No passkey was provided.' : error.message);
        }
        this.internals.setFormValue(data);
        this.internals.form.submit();
    }
});
