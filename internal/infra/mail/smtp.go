package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"time"
)

type SMTP struct {
	address string
	host    string
	from    string
	auth    smtp.Auth
}

func NewSMTP(address, sender, username, password string) (*SMTP, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, errors.New("SMTP_ADDR must be host:port")
	}
	from, err := mail.ParseAddress(sender)
	if err != nil || from.Address != sender {
		return nil, errors.New("SMTP_FROM must be an email address")
	}
	if (username == "") != (password == "") {
		return nil, errors.New("SMTP_USER and SMTP_PASSWORD must be configured together")
	}
	config := &SMTP{address: address, host: host, from: sender}
	if username != "" {
		config.auth = smtp.PlainAuth("", username, password, host)
	}
	return config, nil
}

func (s SMTP) SendConfirmation(ctx context.Context, email, link string) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.address)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.StartTLS(&tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12}); err != nil {
		return err
	}
	if s.auth != nil {
		if err := client.Auth(s.auth); err != nil {
			return err
		}
	}
	if err := client.Mail(s.from); err != nil {
		return err
	}
	if err := client.Rcpt(email); err != nil {
		return err
	}
	body, err := client.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(body, "From: %s\r\nTo: %s\r\nSubject: Confirm your email\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nOpen this link to confirm your email. It expires in 30 minutes.\r\n\r\n%s\r\n\r\nIf you did not create this account, you can ignore this message.\r\n", s.from, email, link)
	if err != nil {
		return err
	}
	if err := body.Close(); err != nil {
		return err
	}
	return client.Quit()
}
