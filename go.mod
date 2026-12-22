module github.com/GoreeCloud/goreeshield

go 1.26.0

require (
	github.com/GoreeCloud/mesh/examples/mesh-identity-go v0.0.0-20261222085041-446cd97e5b24
	github.com/coreos/go-oidc/v3 v3.22.0
	github.com/go-jose/go-jose/v4 v4.1.9
	golang.org/x/oauth2 v0.38.0
	golang.org/x/sys v0.50.0
	golang.org/x/time v0.16.0
)

require github.com/GoreeCloud/mesh/examples/mesh-core-go v0.0.0 // indirect

// Mesh keeps both packages in one repository and gives this one no version of
// its own. Both lines must name the same Mesh revision.
replace github.com/GoreeCloud/mesh/examples/mesh-core-go => github.com/GoreeCloud/mesh/examples/mesh-core-go v0.0.0-20261222085041-446cd97e5b24
