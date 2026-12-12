package auth

import (
	"testing"
	"time"

	"aigw-control-plane/internal/domain"
)

func TestPasswordAndJWTAndRBAC(t *testing.T) {
	hash, err := HashPassword("supersecret123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword("supersecret123", hash) {
		t.Fatal("VerifyPassword failed on correct password")
	}
	if VerifyPassword("wrong", hash) {
		t.Fatal("VerifyPassword succeeded on wrong password")
	}

	mgr := NewJWTManager([]byte("0123456789abcdef0123456789abcdef"), time.Minute)
	tok, _, err := mgr.Issue(domain.CPUser{UserID: "usr_1", Username: "alice", IsPlatformAdmin: false})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	uid, uname, isAdm, err := mgr.Verify(tok)
	if err != nil || uid != "usr_1" || uname != "alice" || isAdm {
		t.Fatalf("Verify unexpected: uid=%q uname=%q adm=%v err=%v", uid, uname, isAdm, err)
	}

	p := &Principal{
		UserID:    "usr_1",
		TeamRoles: map[string]string{"team_a": "ROLE_ADMIN"},
	}
	if !p.CanAccessTeam("team_a", "ROLE_OWNER", "ROLE_ADMIN") {
		t.Fatal("expected team_a admin access")
	}
	if p.CanAccessTeam("team_b") {
		t.Fatal("expected team_b denied")
	}

	id, raw, th, err := GenerateAPIToken()
	if err != nil || id == "" || raw == "" || len(th) != 32 {
		t.Fatalf("GenerateAPIToken unexpected: id=%q len=%d err=%v", id, len(th), err)
	}
}
