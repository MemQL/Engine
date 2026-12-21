package magiclink

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/smtp"
	"time"
)

// mailer sends plain text through one mailbox, over TLS from the first byte.
type mailer struct {
	addr, host, username, password, from string
	// roots are the authorities the server is checked against. Nil means the
	// system's.
	roots *x509.CertPool
}

// errMail is all a sender learns. A remote server can echo any part of a
// message, so what it answers never reaches a caller or a log.
var errMail = errors.New("mail not delivered")

func (m *mailer) send(ctx context.Context, to, subject, text string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12, RootCAs: m.roots}}
	conn, err := dialer.DialContext(ctx, "tcp", m.addr)
	if err != nil {
		return errMail
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return errMail
	}
	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return errMail
	}
	defer client.Close()
	if client.Auth(smtp.PlainAuth("", m.username, m.password, m.host)) != nil || client.Mail(m.from) != nil || client.Rcpt(to) != nil {
		return errMail
	}
	body, err := client.Data()
	if err != nil {
		return errMail
	}
	_, err = fmt.Fprintf(body, "From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s", m.from, to, subject, text)
	if err != nil || body.Close() != nil {
		return errMail
	}
	_ = client.Quit()
	return nil
}
