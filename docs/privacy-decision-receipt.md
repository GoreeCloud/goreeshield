# GoreeShield signature capability — Privacy Decision Receipt

Synthetic Linux development only; stacked on the instance-bound consent draft.
The existing fixed InstanceGate.Check remains authoritative for this fixture.
CheckReceipt invokes it once and projects a closed typed receipt, with no new
authorization path, state store, endpoint or processing operation.

A matching check reports the fixed fictional purpose, notice version, matched
revision, and consent_check_matched=true. Every refused check returns the
same fixed receipt without revision, credential, instance/tenant/subject
identifiers, caller-controlled text, reason detail, or path. Denial therefore
does not disclose record existence or the current consent revision through
the receipt fields. Timing and external verifier side channels are not covered.

Both decisions explicitly report synthetic_only=true,
source_effect_observed=false, withdrawal_completion_verified=false,
signer_authenticated=false, processing_authorized=false,
production_authorized=false. Receipt values are point-in-time local
observations, not bearer grants or signed proof. Rechecking after withdrawal
is mandatory; the prior receipt never authorizes processing. There is no
durable retention or cross-host replay protection. No real identities,
personal data, credential persistence, source action, network endpoint or
compliance assertion. Real receipts require actual owning-product enforcement
and independently authenticated evidence, retention and user-facing GC UI
acceptance. All mandatory platform integrations remain unqualified.
Do not merge ahead of the draft dependency chain.

Local verification: existing reviewed Go toolchain, offline module
resolution, scoped and authz regression tests, full race suite and vet.
