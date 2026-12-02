package auth

import "testing"

func TestMapRole(t *testing.T) {
	p := OIDCProvider{RoleMapping: map[string][]string{"admin": {"it-admins"}, "editor": {"it-ops"}, "viewer": {"staff"}}}
	cases := []struct {
		groups []string
		want   string
	}{
		{[]string{"staff", "it-admins"}, "admin"},
		{[]string{"it-ops"}, "editor"},
		{[]string{"staff"}, "viewer"},
		{[]string{"marketing"}, ""},
	}
	for _, c := range cases {
		if got := MapRole(p, c.groups); got != c.want {
			t.Errorf("%v: got %q want %q", c.groups, got, c.want)
		}
	}
	p.DefaultRole = "viewer"
	if MapRole(p, nil) != "viewer" {
		t.Error("default role not applied")
	}
}
