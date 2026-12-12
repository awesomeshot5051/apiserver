// The browser side of a passkey step. It only moves data between the ETVaultGuard API and the browser's
// passkey API (navigator.credentials). Nothing here decides whether a passkey is good: the server verifies.
(function () {
  'use strict';
  var id = location.pathname.split('/').pop();
  var base = '/v1/web/passkey/' + encodeURIComponent(id);
  var title = document.getElementById('title');
  var lead = document.getElementById('lead');
  var button = document.getElementById('go');
  var statusLine = document.getElementById('status');
  var ceremony = null;

  function decode(text) {
    var s = text.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) { s += '='; }
    var raw = atob(s);
    var bytes = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) { bytes[i] = raw.charCodeAt(i); }
    return bytes.buffer;
  }

  function encode(buffer) {
    var bytes = new Uint8Array(buffer);
    var s = '';
    for (var i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function say(text, kind) {
    statusLine.textContent = text;
    statusLine.className = kind || '';
  }

  function fail(text) {
    say(text, 'error');
    button.disabled = false;
  }

  function descriptors(list) {
    return (list || []).map(function (d) {
      return { type: d.type, id: decode(d.id), transports: d.transports };
    });
  }

  async function register(pk) {
    pk.challenge = decode(pk.challenge);
    pk.user.id = decode(pk.user.id);
    pk.excludeCredentials = descriptors(pk.excludeCredentials);
    var cred = await navigator.credentials.create({ publicKey: pk });
    return {
      id: cred.id,
      rawId: encode(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: {
        attestationObject: encode(cred.response.attestationObject),
        clientDataJSON: encode(cred.response.clientDataJSON),
        transports: cred.response.getTransports ? cred.response.getTransports() : []
      },
      clientExtensionResults: cred.getClientExtensionResults()
    };
  }

  async function authenticate(pk) {
    pk.challenge = decode(pk.challenge);
    pk.allowCredentials = descriptors(pk.allowCredentials);
    var cred = await navigator.credentials.get({ publicKey: pk });
    return {
      id: cred.id,
      rawId: encode(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: {
        authenticatorData: encode(cred.response.authenticatorData),
        clientDataJSON: encode(cred.response.clientDataJSON),
        signature: encode(cred.response.signature),
        userHandle: cred.response.userHandle ? encode(cred.response.userHandle) : undefined
      },
      clientExtensionResults: cred.getClientExtensionResults()
    };
  }

  async function run() {
    button.disabled = true;
    say('Waiting for your passkey...');
    try {
      var credential = ceremony.purpose === 'REGISTER'
        ? await register(ceremony.options.publicKey)
        : await authenticate(ceremony.options.publicKey);
      var response = await fetch(base + '/finish', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(credential)
      });
      if (!response.ok) {
        fail('The server did not accept this passkey. Go back to ETVaultGuard and start again.');
        button.hidden = true;
        return;
      }
      title.textContent = 'Done';
      lead.textContent = 'You can close this tab and go back to ETVaultGuard.';
      button.hidden = true;
      say('Passkey accepted.', 'ok');
    } catch (e) {
      // The person closed the prompt, or the browser or device cannot do it.
      fail('That did not work (' + (e && e.name ? e.name : 'error') + '). You can try again.');
    }
  }

  async function start() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      lead.textContent = 'This browser cannot use passkeys.';
      return;
    }
    try {
      var response = await fetch(base + '/options', { headers: { 'Accept': 'application/json' } });
      if (!response.ok) { throw new Error('expired'); }
      ceremony = await response.json();
    } catch (e) {
      lead.textContent = 'This link has expired or was already used. Go back to ETVaultGuard and start again.';
      return;
    }
    title.textContent = ceremony.purpose === 'REGISTER' ? 'Add a passkey' : 'Sign in with a passkey';
    lead.textContent = ceremony.purpose === 'REGISTER'
      ? 'Press Continue, then follow your device\'s prompt to create the passkey.'
      : 'Press Continue, then use your passkey.';
    button.disabled = false;
    button.addEventListener('click', run);
  }

  start();
}());
