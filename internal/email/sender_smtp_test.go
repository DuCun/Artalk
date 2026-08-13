package email

import (
	"net/smtp"
	"testing"

	"github.com/artalkjs/artalk/v2/internal/config"
)

func TestNewSmtpSenderAuth(t *testing.T) {
	tests := []struct {
		name string
		conf config.SMTPConf
		want bool
	}{
		{name: "disabled", conf: config.SMTPConf{Host: "smtp.example.com", Username: "user"}},
		{name: "enabled", conf: config.SMTPConf{Host: "smtp.example.com", Username: "user", AllowInsecureAuth: true}, want: true},
		{name: "empty username", conf: config.SMTPConf{Host: "smtp.example.com", AllowInsecureAuth: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewSmtpSender(tt.conf).dialer.Auth != nil
			if got != tt.want {
				t.Fatalf("Auth configured = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewSmtpSenderTLSConfig(t *testing.T) {
	tests := []struct {
		name               string
		insecureSkipVerify bool
		allowInsecureAuth  bool
	}{
		{name: "verify certificate"},
		{name: "skip certificate verification", insecureSkipVerify: true},
		{name: "with insecure auth", insecureSkipVerify: true, allowInsecureAuth: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := NewSmtpSender(config.SMTPConf{
				Host:               "smtp.example.com",
				Username:           "user",
				AllowInsecureAuth:  tt.allowInsecureAuth,
				InsecureSkipVerify: tt.insecureSkipVerify,
			})
			if sender.dialer.TLSConfig == nil {
				t.Fatal("TLSConfig is nil")
			}
			if sender.dialer.TLSConfig.ServerName != "smtp.example.com" {
				t.Fatalf("ServerName = %q, want smtp.example.com", sender.dialer.TLSConfig.ServerName)
			}
			if sender.dialer.TLSConfig.InsecureSkipVerify != tt.insecureSkipVerify {
				t.Fatalf("InsecureSkipVerify = %v, want %v", sender.dialer.TLSConfig.InsecureSkipVerify, tt.insecureSkipVerify)
			}
			if (sender.dialer.Auth != nil) != tt.allowInsecureAuth {
				t.Fatalf("Auth configured = %v, want %v", sender.dialer.Auth != nil, tt.allowInsecureAuth)
			}
		})
	}
}

func TestPlainAuthStart(t *testing.T) {
	auth := &plainAuth{host: "smtp.example.com", username: "user", password: "secret"}

	for _, tls := range []bool{false, true} {
		t.Run(map[bool]string{false: "plaintext", true: "TLS"}[tls], func(t *testing.T) {
			mechanism, response, err := auth.Start(&smtp.ServerInfo{Name: "smtp.example.com", TLS: tls, Auth: []string{"LOGIN", "plain"}})
			if err != nil {
				t.Fatal(err)
			}
			if mechanism != "PLAIN" || string(response) != "\x00user\x00secret" {
				t.Fatalf("Start() = %q, %q; want PLAIN credentials", mechanism, response)
			}
		})
	}
}

func TestPlainAuthErrors(t *testing.T) {
	auth := &plainAuth{host: "smtp.example.com", username: "user", password: "secret"}

	if _, _, err := auth.Start(&smtp.ServerInfo{Name: "other.example.com", Auth: []string{"PLAIN"}}); err == nil {
		t.Fatal("Start() accepted a mismatched host")
	}
	if _, _, err := auth.Start(&smtp.ServerInfo{Name: "smtp.example.com", Auth: []string{"LOGIN"}}); err == nil {
		t.Fatal("Start() accepted a server without PLAIN")
	}
	if _, err := auth.Next([]byte("challenge"), true); err == nil {
		t.Fatal("Next() accepted an unexpected challenge")
	}
	if response, err := auth.Next(nil, false); err != nil || response != nil {
		t.Fatalf("Next(nil, false) = %q, %v; want nil, nil", response, err)
	}
}
