package email

import (
	"crypto/tls"
	"fmt"
	"net/smtp"
	"strings"

	"github.com/artalkjs/artalk/v2/internal/config"
	"github.com/artalkjs/artalk/v2/internal/log"
	"gopkg.in/gomail.v2"
)

// SmtpSender implements Sender
type SmtpSender struct {
	dialer *gomail.Dialer
}

var _ Sender = (*SmtpSender)(nil)

// NewSmtpSender SMTP
func NewSmtpSender(smtp config.SMTPConf) *SmtpSender {
	d := gomail.NewDialer(smtp.Host, smtp.Port, smtp.Username, smtp.Password)
	d.TLSConfig = &tls.Config{
		ServerName:         smtp.Host,
		InsecureSkipVerify: smtp.InsecureSkipVerify,
	}
	if smtp.AllowInsecureAuth && smtp.Username != "" {
		d.Auth = &plainAuth{host: smtp.Host, username: smtp.Username, password: smtp.Password}
	}

	return &SmtpSender{
		dialer: d,
	}
}

type plainAuth struct {
	host     string
	username string
	password string
}

func (a *plainAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if server.Name != a.host {
		return "", nil, fmt.Errorf("smtp: wrong host name: %s", server.Name)
	}

	plainSupported := false
	for _, mechanism := range server.Auth {
		if strings.EqualFold(mechanism, "PLAIN") {
			plainSupported = true
			break
		}
	}
	if !plainSupported {
		return "", nil, fmt.Errorf("smtp: server does not support AUTH PLAIN")
	}

	return "PLAIN", []byte("\x00" + a.username + "\x00" + a.password), nil
}

func (a *plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, fmt.Errorf("smtp: unexpected server challenge for AUTH PLAIN")
	}
	return nil, nil
}

func (s *SmtpSender) Send(email *Email) bool {
	m := getCookedEmail(email)

	// 发送邮件
	if err := s.dialer.DialAndSend(m); err != nil {
		log.Error("[Email] ", "Email sending failed via SMTP ", err)
		return false
	}

	return true
}
