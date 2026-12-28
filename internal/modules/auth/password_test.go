package auth

import (
	"strings"
	"testing"
)

func TestPasswordHashVerification(t *testing.T) {
	password := "অ্যাকাউন্টের-নিরাপদ-পাসওয়ার্ড-2026"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(password, hash) {
		t.Fatal("valid password was rejected")
	}
	if CheckPassword(password+"!", hash) {
		t.Fatal("invalid password was accepted")
	}
}

func TestPasswordPolicyAndHashBounds(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("weak password was accepted")
	}
	if _, err := HashPassword(strings.Repeat("x", 129)); err == nil {
		t.Fatal("oversized password was accepted")
	}
	if CheckPassword("password", "$argon2id$v=19$m=4294967295,t=10,p=8$YQ$YQ") {
		t.Fatal("hostile Argon2 parameters were accepted")
	}
}

func TestRandomVerificationCodeShape(t *testing.T) {
	code, err := randomAlphaNumeric(8)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 8 || !validVerificationCode(code) {
		t.Fatalf("unexpected verification code shape: %q", code)
	}
	if validVerificationCode("ABCD-123") || validVerificationCode("ABCD123") {
		t.Fatal("invalid verification code shape was accepted")
	}
}

func TestSafeReturnURL(t *testing.T) {
	for _, value := range []string{"/dashboard", "/dashboard/profile?tab=about"} {
		if !safeReturnURL(value) {
			t.Errorf("expected safe URL: %q", value)
		}
	}
	for _, value := range []string{"https://example.com", "//example.com", "/\\example.com", "/%2f%2fevil.example", "/%5cevil.example", "javascript:alert(1)", ""} {
		if safeReturnURL(value) {
			t.Errorf("unsafe URL accepted: %q", value)
		}
	}
}
