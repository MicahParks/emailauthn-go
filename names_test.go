package emailauthn

import "testing"

func TestNames(t *testing.T) {
	n := loadVectors(t).Names
	if got := UserName(n.Project, n.User); got != n.UserName {
		t.Errorf("UserName = %q, want %q", got, n.UserName)
	}
	if got := SessionName(n.Project, n.User, n.Session); got != n.SessionName {
		t.Errorf("SessionName = %q, want %q", got, n.SessionName)
	}
	if project, user, err := ParseUserName(n.UserName); err != nil || project != n.Project || user != n.User {
		t.Errorf("ParseUserName(%q) = %q, %q, %v", n.UserName, project, user, err)
	}
	if project, user, session, err := ParseSessionName(n.SessionName); err != nil || project != n.Project || user != n.User || session != n.Session {
		t.Errorf("ParseSessionName(%q) = %q, %q, %q, %v", n.SessionName, project, user, session, err)
	}
}

func TestParseNamesRefuse(t *testing.T) {
	n := loadVectors(t).Names
	for _, name := range n.InvalidUserNames {
		if project, user, err := ParseUserName(name); err == nil {
			t.Errorf("ParseUserName(%q) = %q, %q, want an error", name, project, user)
		}
	}
	for _, name := range n.InvalidSessionNames {
		if project, user, session, err := ParseSessionName(name); err == nil {
			t.Errorf("ParseSessionName(%q) = %q, %q, %q, want an error", name, project, user, session)
		}
	}
}
