package emailauthn

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	userPattern    = "projects/{project}/users/{user}"
	sessionPattern = "projects/{project}/users/{user}/sessions/{session}"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func UserName(project, user string) string {
	return "projects/" + project + "/users/" + user
}

func SessionName(project, user, session string) string {
	return UserName(project, user) + "/sessions/" + session
}

func ParseUserName(name string) (project, user string, err error) {
	ids, err := parseName(userPattern, name)
	if err != nil {
		return "", "", err
	}
	return ids[0], ids[1], nil
}

func ParseSessionName(name string) (project, user, session string, err error) {
	ids, err := parseName(sessionPattern, name)
	if err != nil {
		return "", "", "", err
	}
	return ids[0], ids[1], ids[2], nil
}

func parseName(pattern, name string) ([]string, error) {
	want := strings.Split(pattern, "/")
	got := strings.Split(name, "/")
	if len(want) != len(got) {
		return nil, fmt.Errorf("%q is not shaped like %s", name, pattern)
	}
	var ids []string
	for i, segment := range want {
		if !strings.HasPrefix(segment, "{") {
			if segment != got[i] {
				return nil, fmt.Errorf("%q is not shaped like %s", name, pattern)
			}
			continue
		}
		if !uuidPattern.MatchString(got[i]) {
			return nil, fmt.Errorf("%q has a malformed %s", name, segment)
		}
		ids = append(ids, got[i])
	}
	return ids, nil
}
