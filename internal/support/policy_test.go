package support

import (
	"errors"
	"testing"
)

func pointer(value string) *string { return &value }

func TestACLMatrix(t *testing.T) {
	for _, tc := range []struct {
		id, role, actor, state        string
		assignee                      *string
		read, notes, public, internal bool
	}{
		{"ACL-01-new", "user", "a", "new", nil, true, false, true, false},
		{"ACL-01-work", "user", "a", "in_progress", pointer("s1"), true, false, true, false},
		{"ACL-02", "user", "a", "closed", pointer("s1"), true, false, false, false},
		{"ACL-03", "user", "b", "in_progress", pointer("s1"), false, false, false, false},
		{"ACL-04", "specialist", "s1", "new", nil, true, false, false, false},
		{"ACL-05", "specialist", "s1", "in_progress", pointer("s1"), true, true, true, true},
		{"ACL-06", "specialist", "s1", "closed", pointer("s1"), true, true, false, false},
		{"ACL-07", "specialist", "s2", "in_progress", pointer("s1"), false, false, false, false},
		{"ACL-07-closed", "specialist", "s2", "closed", pointer("s1"), false, false, false, false},
		{"ACL-08", "specialist", "s1", "closed", nil, false, false, false, false},
		{"ACL-09", "", "", "new", nil, false, false, false, false},
		{"unknown-role", "admin", "a", "new", nil, false, false, false, false},
		{"unknown-state", "user", "a", "deleted", nil, false, false, false, false},
	} {
		t.Run(tc.id, func(t *testing.T) {
			actor := Actor{ID: tc.actor, Role: tc.role}
			ticket := Ticket{AuthorID: "a", AssigneeID: tc.assignee, State: tc.state, PublicRevision: 3}
			for operation, want := range map[string]bool{"detail": tc.read, "messages": tc.read, "notes": tc.notes, "append_public": tc.public, "append_note": tc.internal} {
				err := Authorize(actor, ticket, operation, 3)
				if (err == nil) != want {
					t.Errorf("operation %s allowed=%v error=%v", operation, want, err)
				}
			}
		})
	}
}

func TestTransitionsAndErrorPriority(t *testing.T) {
	a := Actor{ID: "a", Role: "user"}
	s := Actor{ID: "s1", Role: "specialist"}
	if AuthorizeCreate(a) != nil || !errors.Is(AuthorizeCreate(s), ErrForbidden) || !errors.Is(AuthorizeCreate(Actor{}), ErrForbidden) {
		t.Fatal("TR-01 create policy mismatch")
	}
	for _, tc := range []struct {
		id, op, state string
		actor         Actor
		assignee      *string
		want          error
	}{
		{"TR-02", "claim", "new", s, nil, nil},
		{"TR-03", "close", "new", a, nil, nil},
		{"TR-04-author", "close", "in_progress", a, pointer("s1"), nil},
		{"TR-04-assignee", "close", "in_progress", s, pointer("s1"), nil},
		{"TR-05", "reopen", "closed", a, nil, nil},
		{"TR-06", "reopen", "closed", a, pointer("s1"), nil},
		{"TR-07", "transfer", "in_progress", s, pointer("s1"), nil},
		{"repeated-close", "close", "closed", a, nil, ErrConflict},
		{"repeated-reopen", "reopen", "new", a, nil, ErrConflict},
		{"specialist-reopen", "reopen", "closed", s, pointer("s1"), ErrForbidden},
		{"closed-transfer", "transfer", "closed", s, pointer("s1"), ErrConflict},
		{"author-transfer", "transfer", "in_progress", a, pointer("s1"), ErrForbidden},
		{"author-claim", "claim", "new", a, nil, ErrForbidden},
		{"deny-default", "delete", "new", a, nil, ErrForbidden},
	} {
		t.Run(tc.id, func(t *testing.T) {
			ticket := Ticket{AuthorID: "a", AssigneeID: tc.assignee, State: tc.state, PublicRevision: 1}
			if err := Authorize(tc.actor, ticket, tc.op, 1); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
	ticket := Ticket{AuthorID: "a", AssigneeID: pointer("s1"), State: "in_progress", PublicRevision: 2}
	for _, tc := range []struct {
		actor Actor
		op    string
		want  error
	}{
		{Actor{ID: "b", Role: "user"}, "append_note", ErrNotFound},
		{a, "append_note", ErrForbidden},
		{a, "append_public", ErrConflict},
	} {
		if err := Authorize(tc.actor, ticket, tc.op, 1); !errors.Is(err, tc.want) {
			t.Fatalf("priority got %v want %v", err, tc.want)
		}
	}
	for _, target := range []Actor{{}, s, {ID: "a", Role: "user"}, {ID: "admin", Role: "admin"}} {
		if !errors.Is(ValidateTransfer(s, target), ErrInvalidInput) {
			t.Fatal("invalid target accepted")
		}
	}
	if err := ValidateTransfer(s, Actor{ID: "s2", Role: "specialist"}); err != nil {
		t.Fatal(err)
	}
}
