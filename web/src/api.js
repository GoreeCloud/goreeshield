// Same-origin client for the loopback preview. It stores nothing.
export const CHANGED = 'changed';
export const UNAVAILABLE = 'unavailable';

class RequestError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {...options, cache: 'no-store', credentials: 'omit', redirect: 'error'});
  } catch {
    throw new RequestError(UNAVAILABLE);
  }
  if (!response.ok) throw new RequestError(response.status === 409 ? CHANGED : UNAVAILABLE);
  try {
    return await response.json();
  } catch {
    throw new RequestError(UNAVAILABLE);
  }
}

const post = (snapshot, path, body) => request(path, {
  method: 'POST',
  headers: {'Content-Type': 'application/json', 'X-Preview-Token': snapshot.token},
  body: JSON.stringify({...body, revision: snapshot.revision}),
});

export const readChoices = () => request('/api/v1/choices');
export const explain = (snapshot, purpose, grant) => post(snapshot, '/api/v1/impact', {purpose, grant});
export const recordChoice = (snapshot, choice) => post(snapshot, '/api/v1/choices', choice);
export const withdrawAll = snapshot => post(snapshot, '/api/v1/withdraw-all', {});
