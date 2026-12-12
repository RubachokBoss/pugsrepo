package support

func AuthorizeCreate(actor Actor) error {
	if actor.ID == "" || actor.Role != "user" {
		return ErrForbidden
	}
	return nil
}

func CanRead(actor Actor, ticket Ticket) bool {
	if actor.ID == "" {
		return false
	}
	if ticket.State != "new" && ticket.State != "in_progress" && ticket.State != "closed" {
		return false
	}
	switch actor.Role {
	case "user":
		return ticket.AuthorID == actor.ID
	case "specialist":
		if ticket.State == "new" {
			return ticket.AssigneeID == nil
		}
		return ticket.AssigneeID != nil && *ticket.AssigneeID == actor.ID
	default:
		return false
	}
}

// Authorize checks 404 -> 403 -> 409; no version or assignment in any error.
func Authorize(actor Actor, ticket Ticket, operation string, revision int64) error {
	if !CanRead(actor, ticket) {
		return ErrNotFound
	}
	assigned := actor.Role == "specialist" && ticket.AssigneeID != nil && *ticket.AssigneeID == actor.ID
	author := actor.Role == "user" && ticket.AuthorID == actor.ID
	allowed, stateAllowed := false, true
	switch operation {
	case "detail", "messages":
		allowed = true
	case "notes":
		allowed = assigned
	case "append_public":
		allowed, stateAllowed = author || assigned, ticket.State != "closed"
	case "append_note", "transfer":
		allowed, stateAllowed = assigned, ticket.State == "in_progress"
	case "claim":
		allowed, stateAllowed = actor.Role == "specialist", ticket.State == "new" && ticket.AssigneeID == nil
	case "close":
		allowed, stateAllowed = author || assigned, ticket.State != "closed"
	case "reopen":
		allowed, stateAllowed = author, ticket.State == "closed"
	}
	if !allowed {
		return ErrForbidden
	}
	read := operation == "detail" || operation == "messages" || operation == "notes"
	if !stateAllowed || (!read && (revision < 1 || revision != ticket.PublicRevision)) {
		return ErrConflict
	}
	return nil
}

func ValidateTransfer(actor, target Actor) error {
	if target.ID == "" || target.ID == actor.ID || target.Role != "specialist" {
		return ErrInvalidInput
	}
	return nil
}
