package support

import (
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
			for operation, want := range map[string]bool{"detail": tc.read, "messages": tc.read, "notes": tc.notes} {
				err := Authorize(actor, ticket, operation, 3)
				if (err == nil) != want {
					t.Errorf("operation %s allowed=%v error=%v", operation, want, err)
				}
			}
		})
	}
}
