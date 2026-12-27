// Same-origin client for the Privacy Center. It stores nothing.
export const CHANGED = 'changed';
export const UNAVAILABLE = 'unavailable';
export const SIGNED_OUT = 'signed-out';
export const REFUSED = 'refused';
export const BUSY = 'busy';

const CODES = {401: SIGNED_OUT, 403: REFUSED, 409: CHANGED, 429: BUSY};

class RequestError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {...options, cache: 'no-store', credentials: 'same-origin', redirect: 'error'});
  } catch {
    throw new RequestError(UNAVAILABLE);
  }
  if (!response.ok) throw new RequestError(CODES[response.status] ?? UNAVAILABLE);
  try {
    return await response.json();
  } catch {
    throw new RequestError(UNAVAILABLE);
  }
}

const send = (token, path, body) => request(path, {
  method: 'POST',
  headers: {'Content-Type': 'application/json', 'X-GoreeShield-Token': token},
  body: JSON.stringify(body),
});
const post = (snapshot, path, body) => send(snapshot.token, path, {...body, revision: snapshot.revision});

export const readSession = () => request('/api/v1/session');
export const signIn = (session, anotherAccount) => send(session.token, '/api/v1/sign-in', {another_account: anotherAccount});
export const signOut = session => send(session.token, '/api/v1/sign-out', {});

export const readConnections = () => request('/api/v1/connections');
export const decideConnection = (token, {id, revision}, allow) => send(token, '/api/v1/connections', {id, revision, allow, acknowledged: allow});
export const withdrawConnections = token => send(token, '/api/v1/connections/withdraw-all', {});

export const readChoices = () => request('/api/v1/choices');
export const explain = (snapshot, purpose, grant) => post(snapshot, '/api/v1/impact', {purpose, grant});
export const recordChoice = (snapshot, choice) => post(snapshot, '/api/v1/choices', choice);
export const withdrawAll = snapshot => post(snapshot, '/api/v1/withdraw-all', {});
