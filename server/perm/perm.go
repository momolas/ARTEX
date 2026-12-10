// Package perm lists the permissions an API route can require.
//
// Every route is registered with one of them (Server.handle). Routes default
// closed (zero perm is denied with 403).
package perm

// Perm is the permission a route needs. The zero value means "not set", and
// a route without a permission is denied.
type Perm uint8

const (
	// Public routes are served without a session (sign-in, health, ready).
	Public Perm = iota + 1
	// Read requires a valid session or PAT (viewer, operator, admin).
	Read
	// Write requires operator or admin role (and write/admin PAT scope).
	Write
	// Admin requires admin role (and admin PAT scope).
	Admin
)

func (p Perm) String() string {
	switch p {
	case Public:
		return "public"
	case Read:
		return "read"
	case Write:
		return "write"
	case Admin:
		return "admin"
	}
	return "none"
}
