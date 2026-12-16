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

  var details = null;
  var codeBox = document.getElementById('code');
  var context = document.getElementById('context');

  function describe() {
    var when = details.requestedAt ? new Date(details.requestedAt).toLocaleString() : 'a moment ago';
    var where = details.network ? 'from the network ' + details.network : 'from a network that could not be identified';
    return 'Requested at ' + when + ' ' + where + '.';
  }

  async function fetchOptions() {
    var response = await fetch(base + '/options', { headers: { 'Accept': 'application/json' } });
    if (!response.ok) { throw new Error('expired'); }
    ceremony = await response.json();
  }

  async function send(path, body) {
    return fetch(base + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
  }

  async function approve() {
    button.disabled = true;
    say('Approving...');
    try {
      var response = await send('/confirm');
      if (!response.ok) {
        fail('The server did not accept this. Go back to ETVaultGuard and start again.');
        button.hidden = true;
        return;
      }
      title.textContent = 'Done';
      lead.textContent = 'You can close this tab and go back to ETVaultGuard.';
      context.textContent = '';
      button.hidden = true;
      say('Sign-in approved.', 'ok');
    } catch (e) {
      fail('That did not work. You can try again.');
    }
  }

  function askToConfirm(username) {
    title.textContent = 'Approve this sign-in?';
    lead.textContent = 'The passkey you used belongs to the account "' + username + '". Approve only if you started this sign-in '
      + 'just now in the ETVaultGuard app.';
    context.textContent = describe();
    button.textContent = 'Approve sign-in';
    button.disabled = false;
    button.removeEventListener('click', run);
    button.addEventListener('click', approve);
    say('');
  }

  async function run() {
    button.disabled = true;
    say('');
    try {
      if (details.codeRequired) {
        // The code shown in the app has to be typed first. A wrong one says nothing about why it was wrong.
        var checked = await send('/code', { code: codeBox.value });
        if (!checked.ok) {
          fail(checked.status === 429 ? 'Too many tries. Wait a minute and start again in the app.'
            : 'That code was not accepted. Check the code in the ETVaultGuard app.');
          return;
        }
        codeBox.hidden = true;
        await fetchOptions();
      }
      say('Waiting for your passkey...');
      var credential = ceremony.purpose === 'REGISTER'
        ? await register(ceremony.options.publicKey)
        : await authenticate(ceremony.options.publicKey);
      var response = await send('/finish', credential);
      if (!response.ok) {
        fail('The server did not accept this passkey. Go back to ETVaultGuard and start again.');
        button.hidden = true;
        return;
      }
      var result = await response.json();
      if (result.confirm) {
        askToConfirm(result.username);
        return;
      }
      title.textContent = 'Done';
      lead.textContent = 'You can close this tab and go back to ETVaultGuard.';
      context.textContent = '';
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
      var response = await fetch(base + '/details', { headers: { 'Accept': 'application/json' } });
      if (!response.ok) { throw new Error('expired'); }
      details = await response.json();
      if (!details.codeRequired) {
        await fetchOptions();
      }
    } catch (e) {
      lead.textContent = 'This link has expired or was already used. Go back to ETVaultGuard and start again.';
      return;
    }
    if (details.purpose === 'REGISTER') {
      title.textContent = 'Add a passkey';
      lead.textContent = 'Press Continue, then follow your device\'s prompt to create the passkey.';
    } else if (details.codeRequired) {
      title.textContent = 'Approve a sign-in?';
      lead.textContent = 'Someone asked to sign in to ETVaultGuard with a passkey. Continue only if you started this just now: '
        + 'type the code the ETVaultGuard app is showing.';
      context.textContent = describe();
      codeBox.hidden = false;
    } else {
      title.textContent = 'Sign in with a passkey';
      lead.textContent = (details.username ? 'Signing in as "' + details.username + '". ' : '')
        + 'Continue only if you started this just now. Press Continue, then use your passkey.';
      context.textContent = describe();
    }
    button.disabled = false;
    button.addEventListener('click', run);
  }

  start();
}());
