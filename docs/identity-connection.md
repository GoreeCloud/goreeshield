# Connection to GoreeCloud Identity

**Internal document revision:** rev.1

**Last edited:** 2026-12-23T19:08:20+00:00

GoreeShield can verify a person with GoreeCloud Identity and let them see and change only their own privacy choices. This is tested code, not a running service: no real issuer, app, credential or account is configured, and the registered purposes are still synthetic.

It follows Identity's [service access-token profile](https://github.com/GoreeCloud/identity/blob/main/docs/SERVICE-ACCESS-TOKENS.md).

## Who is allowed to do what

| Item | Value |
| --- | --- |
| Audience | `shield-api` |
| `shield.choices.read` | See current choices and preview a change |
| `shield.choices.write` | Allow or withdraw a purpose |
| `shield.consent.read` | Let a listed service ask about one purpose, for the person it is serving |

The founder approved the first two names on December 22, 2026. The third is proposed and not registered. Each permission is checked by itself: read never allows a change, and write never allows a view.

Only a signed-in person using a listed app is accepted. Service accounts are refused, because a privacy choice belongs to a person.

## How a call is decided

1. Identity's shared module checks the token's signature, issuer, audience, type, lifetime, app and scope.
2. It asks Identity whether the token is still live. This happens on every call, including reads.
3. GoreeShield opens the choices of the person named by the verified token. A request cannot name a person, Space or instance.
4. Allowing a purpose also needs the digest from the [Privacy Impact Preview](privacy-center-preview.md#privacy-impact-preview). A withdrawal does not.

If Identity cannot be reached, the call is refused as unavailable. An earlier answer is never reused, so **a person cannot withdraw a choice while Identity is down**. An application that enforces a choice must therefore stop optional processing when it cannot confirm the choice.

GoreeShield proves who it is to Identity with a [private key](signed-in-privacy-center.md#keys), never a shared secret.

## How a service asks

An application that acts on a choice has to ask before it acts. Open Sync is the first one.

1. The person's app calls the service with a token for that service. The service [exchanges it at Identity](https://github.com/GoreeCloud/identity/blob/main/docs/SERVICE-ACCESS-TOKENS.md#calling-another-service-for-a-caller) for one that only GoreeShield accepts. It still names the person.
2. The service sends that token and one purpose:

   ```http
   POST /service/v1/consent
   Authorization: Bearer <exchanged token>
   Content-Type: application/json

   {"purpose": "demo-app-sync"}
   ```

3. GoreeShield answers `{"allowed": true}` or `{"allowed": false}`. It is `true` only for a current choice under the current notice.

| Status | Meaning |
| --- | --- |
| 200 | The answer. It counts for this one action. Do not store it |
| 400 | The question is not in this form |
| 401 | The token is not accepted |
| 403 | A browser asked, or this purpose does not belong to this service |
| 503 | No answer is possible now |

**Anything but `true` means no.** A service that gets no answer must not go on.

The owner lists each service and its purposes in the [`services` setting](signed-in-privacy-center.md#settings). Without it, this address does not exist. A service learns the answer to its own question only: not the other choices, when one changed, or whether another purpose exists. It can never change a choice.

GoreeShield does not check what a service does with the answer.

## Keeping people apart

Choices are stored per instance, Identity Space and person. The Space name is computed from the issuer address, so an operator cannot give two Spaces the same name by mistake. The same account name in two Spaces is two different people.

Changing an issuer address creates a new Space. Earlier choices are not carried over; each person starts with everything off.

The stores still belong to one Linux account. File names do not contain the person's ID, but this is not encryption or operating-system isolation.

## Code

| Package | Purpose |
| --- | --- |
| `internal/identity` | Connects Identity's shared module to GoreeShield's `authz` check |
| `internal/personal` | View, explain, allow and withdraw for the verified person |
| `cmd/goreeshield-identity-check` | Test service for Identity's disposable engine. Accepts only that loopback issuer. Never deploy it |

The checks come from Identity's [shared Go module](https://github.com/GoreeCloud/identity/tree/main/integrations/oidc/accesstoken), at an exact revision recorded in `go.mod` and `go.sum`. It is Apache-2.0 and uses go-jose 4.1.9, also Apache-2.0. It has no stable release yet, so review changes before moving the revision.

## Still needed before real use

- Encrypted storage. The [web service](signed-in-privacy-center.md) has request limits, and tested backup and restore.
- Enforcement by each application that owns data. Open Sync is the first to ask.
- Real app registration and a deployed issuer, each with its own approval.
