package email

import (
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/artalkjs/artalk/v2/internal/config"
	"github.com/stretchr/testify/require"
)

func TestSMTPDelivery(t *testing.T) {
	for _, accept := range []bool{true, false} {
		t.Run(map[bool]string{true: "accepted", false: "recipient rejected"}[accept], func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })
			require.NoError(t, listener.(*net.TCPListener).SetDeadline(time.Now().Add(5*time.Second)))
			delivered := make(chan string, 1)
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				text := textproto.NewConn(conn)
				text.PrintfLine("220 localhost SMTP")
				for {
					line, err := text.ReadLine()
					if err != nil {
						done <- err
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"), strings.HasPrefix(line, "MAIL FROM:"):
						text.PrintfLine("250 OK")
					case strings.HasPrefix(line, "RCPT TO:"):
						if !accept {
							text.PrintfLine("550 recipient rejected")
							done <- nil
							return
						}
						text.PrintfLine("250 OK")
					case line == "DATA":
						text.PrintfLine("354 send message")
						raw, err := text.ReadDotBytes()
						if err != nil {
							done <- err
							return
						}
						delivered <- string(raw)
						text.PrintfLine("250 queued")
					case line == "QUIT":
						text.PrintfLine("221 bye")
						done <- nil
						return
					default:
						done <- fmt.Errorf("unexpected SMTP command: %s", line)
						return
					}
				}
			}()
			sender, err := NewSender(EmailConf{EmailConf: config.EmailConf{SendType: config.TypeSMTP, SMTP: config.SMTPConf{Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}}})
			require.NoError(t, err)
			email := &Email{FromAddr: "noreply@example.org", FromName: "Artalk", ToAddr: "reader@example.org", Subject: "Reply notification", Body: "<p>A new reply</p>"}
			require.Equal(t, accept, sender.Send(email))
			require.NoError(t, <-done)
			if accept {
				message, err := mail.ReadMessage(strings.NewReader(<-delivered))
				require.NoError(t, err)
				require.Equal(t, email.ToAddr, message.Header.Get("To"))
				require.Equal(t, email.Subject, message.Header.Get("Subject"))
				body, err := io.ReadAll(quotedprintable.NewReader(message.Body))
				require.NoError(t, err)
				require.Equal(t, email.Body+"\n", string(body))
			} else {
				require.Empty(t, delivered)
			}
		})
	}
}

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
