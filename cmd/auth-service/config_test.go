package main

import "testing"

func TestParseOriginEnforcesHTTPSAndDevLoopback(t *testing.T) {
	valid, err := parseOrigin("https://auth.example.com/", false, "0.0.0.0:8080")
	if err != nil || valid.String() != "https://auth.example.com" {
		t.Fatalf("expected normalized HTTPS origin, got %q, %v", valid.String(), err)
	}
	if _, err := parseOrigin("http://auth.example.com", false, "0.0.0.0:8080"); err == nil {
		t.Fatal("expected HTTP outside dev mode to fail")
	}
	if _, err := parseOrigin("https://auth.example.com/prefix", false, "0.0.0.0:8080"); err == nil {
		t.Fatal("expected origin with path to fail")
	}
	if _, err := parseOrigin("http://127.0.0.1:8080", true, "0.0.0.0:8080"); err == nil {
		t.Fatal("expected non-loopback bind address in dev mode to fail")
	}
	if _, err := parseOrigin("http://auth.example.com", true, "127.0.0.1:8080"); err == nil {
		t.Fatal("expected non-loopback origin in dev mode to fail")
	}
	devOrigin, err := parseOrigin("http://127.0.0.1:8080", true, "127.0.0.1:8080")
	if err != nil || devOrigin.String() != "http://127.0.0.1:8080" {
		t.Fatalf("expected loopback dev origin to succeed, got %q, %v", devOrigin.String(), err)
	}
}
