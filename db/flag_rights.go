package db

import (
	"context"
	"strings"
)

type destinationRightsKey struct{}

// WithDestinationRights returns a context in which CopyMessages and MoveMessages store,
// of the flags a message has in the source mailbox, only those that a user who holds
// rights on the destination mailbox may set there (RFC 4314 section 4). Without it they
// keep every flag, as they do for the owner of the destination, who holds all rights. A
// move within one mailbox keeps them in any case.
func WithDestinationRights(ctx context.Context, rights string) context.Context {
	return context.WithValue(ctx, destinationRightsKey{}, rights)
}

// protectedDestinationFlags returns the flags that a copy or move made with ctx must not
// store in its destination mailbox (WithDestinationRights, protectedFlags).
func protectedDestinationFlags(ctx context.Context) (system int, keywords bool) {
	rights, ok := ctx.Value(destinationRightsKey{}).(string)
	if !ok {
		return 0, false
	}
	return protectedFlags(rights)
}

// protectedFlags returns the flags a user who holds rights on a mailbox may not change
// there, per RFC 4314 section 4: \Seen needs the "s" right, \Deleted "t", and every other
// flag, keywords included, "w". system has the bits of the system flags.
func protectedFlags(rights string) (system int, keywords bool) {
	if !strings.ContainsRune(rights, 's') {
		system |= FlagSeen
	}
	if !strings.ContainsRune(rights, 't') {
		system |= FlagDeleted
	}
	if !strings.ContainsRune(rights, 'w') {
		system |= ^(FlagSeen | FlagDeleted)
		keywords = true
	}
	return system, keywords
}
