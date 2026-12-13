# Containers observation privacy gate (synthetic development only)

Tracks GoreeShield #3 and Containers #6/#226. Stacked on the reviewed
privacy hardening draft #41, not on the documentation-only main.
Preserve the existing promotion chain. Do not promote this work alone.

Reuse the declared purpose registry, tenant/subject verifier boundary,
scoped private choice stores and serialized matching-revision check.
A new optional synthetic purpose admits only aggregate native-session
counts for the local development management fixture, current notice,
and zero observation retention/export. A matching explicit local choice
and exact current store revision are required, not a cached affirmative
decision. Deny withdrawn choices, old grants after regrant, incompatible
purpose/notice/data/recipient/retention, cross-tenant/subject assertions,
unavailable verifier, cancellation, and malformed target references.
No observation data is requested, received, logged, retained or returned.

The privacy purpose is not per-host access authorization. Exact host
and resource authorization belongs to Identity, Mesh and the owner;
Wardveil independently enforces security controls. The trusted future
gateway must supply independently established bindings, purpose and
revision, use an admitted real verifier and recheck before disclosure.
This local gate performs no remote processing or atomic cross-service
authorization/disclosure transaction. The existing same-UID scope store
and lock are not production tenant isolation. No actual users, identity
credentials, network access or remote authority are configured.

Local focused observation tests and existing choices/authz/scoped tests
passed (69 test/subtest passes). The preexisting scoped-directory
negative test initially failed under umask 077 because its requested
0755 directory was actually 0700. A rerun with ordinary test-only umask
022 under a private 0700 temporary parent exercised the intended fixture
and passed. No permission enforcement code or incumbent data changed.
Hosted suite, complete stacked promotion, real Identity, remote
privacy enforcement and release acceptance remain open.
