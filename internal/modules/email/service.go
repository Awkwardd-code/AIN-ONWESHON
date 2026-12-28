package email

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"ain-onweshon/internal/config"
)

type Service struct {
	cfg config.Config
}

func New(cfg config.Config) *Service { return &Service{cfg: cfg} }

func (s *Service) Configured() bool {
	return s.cfg.SMTPHost != "" && s.cfg.SMTPFromEmail != ""
}

func (s *Service) SendVerification(to, code string, validity time.Duration) error {
	return s.send(to, "আইন অন্বেশন | আপনার ইমেইল যাচাইকরণ কোড", "verification", map[string]string{
		"Code": code, "Minutes": strconv.Itoa(max(1, int(validity.Minutes()))),
	}, "আইন অন্বেশনে নিবন্ধনের জন্য ধন্যবাদ।\n\nআপনার ইমেইল ঠিকানা যাচাই করতে এই কোডটি ব্যবহার করুন: "+code+"\nকোডটি "+strconv.Itoa(max(1, int(validity.Minutes())))+" মিনিট পর্যন্ত বৈধ এবং একবারই ব্যবহার করা যাবে। কাউকে কোডটি জানাবেন না।")
}

func (s *Service) SendEmailChangeVerification(to, code string, validity time.Duration) error {
	minutes := max(1, int(validity.Minutes()))
	return s.send(to, "আইন অন্বেশন | নতুন ইমেইল যাচাই", "email-change", map[string]string{
		"Code": code, "Minutes": strconv.Itoa(minutes),
	}, "আপনার আইন অন্বেশন অ্যাকাউন্টের নতুন ইমেইল ঠিকানা যাচাই করতে এই কোডটি ব্যবহার করুন: "+code+"\nকোডটি "+strconv.Itoa(minutes)+" মিনিট পর্যন্ত বৈধ এবং একবারই ব্যবহার করা যাবে।")
}

func (s *Service) SendEmailChanged(to, newEmail string) error {
	return s.send(to, "আইন অন্বেশন | ইমেইল ঠিকানা পরিবর্তিত হয়েছে", "notice", map[string]string{
		"Heading": "আপনার ইমেইল ঠিকানা পরিবর্তিত হয়েছে", "Message": "আপনার অ্যাকাউন্টের ইমেইল ঠিকানা " + newEmail + " করা হয়েছে। এটি আপনি না করে থাকলে অবিলম্বে অ্যাকাউন্টের নিরাপত্তা পর্যালোচনা করুন।",
	}, "আপনার অ্যাকাউন্টের ইমেইল ঠিকানা "+newEmail+" করা হয়েছে। এটি আপনি না করে থাকলে অবিলম্বে অ্যাকাউন্টের নিরাপত্তা পর্যালোচনা করুন।")
}

func (s *Service) SendPasswordReset(to, link string, validity time.Duration) error {
	minutes := max(1, int(validity.Minutes()))
	return s.send(to, "আইন অন্বেশন | পাসওয়ার্ড পরিবর্তনের অনুরোধ", "password-reset", map[string]string{
		"Link": link, "Minutes": strconv.Itoa(minutes),
	}, "আপনার আইন অন্বেশন অ্যাকাউন্টের পাসওয়ার্ড পরিবর্তনের অনুরোধ গ্রহণ করা হয়েছে।\n\nনতুন পাসওয়ার্ড নির্ধারণ করতে এই লিংকে যান: "+link+"\nলিংকটি "+strconv.Itoa(minutes)+" মিনিট পর্যন্ত বৈধ এবং একবারই ব্যবহার করা যাবে। আপনি অনুরোধটি না করলে এই ইমেইল উপেক্ষা করুন।")
}

func (s *Service) SendPasswordChanged(to string) error {
	return s.send(to, "আইন অন্বেশন | পাসওয়ার্ড পরিবর্তিত হয়েছে", "notice", map[string]string{
		"Heading": "আপনার পাসওয়ার্ড পরিবর্তিত হয়েছে", "Message": "আপনার অ্যাকাউন্টের পাসওয়ার্ড পরিবর্তন সফলভাবে সম্পন্ন হয়েছে। এটি আপনি না করে থাকলে অবিলম্বে অ্যাকাউন্টের নিরাপত্তা পর্যালোচনা করুন।",
	}, "আপনার অ্যাকাউন্টের পাসওয়ার্ড পরিবর্তন সফলভাবে সম্পন্ন হয়েছে। এটি আপনি না করে থাকলে অবিলম্বে অ্যাকাউন্টের নিরাপত্তা পর্যালোচনা করুন।")
}

func (s *Service) SendNewLogin(to, device string) error {
	return s.send(to, "আইন অন্বেশন | নতুন লগইন", "notice", map[string]string{
		"Heading": "আপনার অ্যাকাউন্টে নতুন লগইন", "Message": "নতুন একটি ডিভাইস থেকে আপনার অ্যাকাউন্টে প্রবেশ করা হয়েছে (" + device + ")। এটি আপনি না করে থাকলে সক্রিয় সেশন বাতিল করে পাসওয়ার্ড পরিবর্তন করুন।",
	}, "নতুন একটি ডিভাইস থেকে আপনার অ্যাকাউন্টে প্রবেশ করা হয়েছে ("+device+")। এটি আপনি না করে থাকলে সক্রিয় সেশন বাতিল করে পাসওয়ার্ড পরিবর্তন করুন।")
}

func (s *Service) SendGoogleLinked(to string) error {
	return s.send(to, "আইন অন্বেশন | Google অ্যাকাউন্ট সংযুক্ত", "notice", map[string]string{
		"Heading": "Google অ্যাকাউন্ট সংযুক্ত হয়েছে", "Message": "আপনার আইন অন্বেশন অ্যাকাউন্টে একটি Google পরিচয় সংযুক্ত করা হয়েছে। এটি আপনি না করে থাকলে অ্যাকাউন্টের নিরাপত্তা পর্যালোচনা করুন।",
	}, "আপনার আইন অন্বেশন অ্যাকাউন্টে একটি Google পরিচয় সংযুক্ত করা হয়েছে। এটি আপনি না করে থাকলে অ্যাকাউন্টের নিরাপত্তা পর্যালোচনা করুন।")
}

func (s *Service) send(to, subject, templateName string, data map[string]string, plain string) error {
	if !s.Configured() {
		return fmt.Errorf("SMTP email delivery is not configured")
	}
	recipient, err := mail.ParseAddress(to)
	if err != nil || recipient.Address != to {
		return fmt.Errorf("invalid email recipient")
	}
	from, err := mail.ParseAddress(s.cfg.SMTPFromEmail)
	if err != nil || from.Address != s.cfg.SMTPFromEmail {
		return fmt.Errorf("invalid SMTP sender address")
	}
	if strings.ContainsAny(subject+s.cfg.SMTPFromName, "\r\n") {
		return fmt.Errorf("invalid email header value")
	}
	htmlBody, err := renderHTML(templateName, data)
	if err != nil {
		return fmt.Errorf("render email template: %w", err)
	}
	message, err := alternativeMessage(from, recipient, s.cfg.SMTPFromName, subject, plain, htmlBody)
	if err != nil {
		return err
	}

	address := net.JoinHostPort(s.cfg.SMTPHost, s.cfg.SMTPPort)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if s.cfg.SMTPPort == "465" {
		conn, err = tls.DialWithDialer(dialer, "tcp", address, &tls.Config{ServerName: s.cfg.SMTPHost, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = dialer.Dial("tcp", address)
	}
	if err != nil {
		return fmt.Errorf("connect to SMTP server: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	client, err := smtp.NewClient(conn, s.cfg.SMTPHost)
	if err != nil {
		return fmt.Errorf("initialize SMTP client: %w", err)
	}
	defer client.Close()
	if s.cfg.SMTPPort != "465" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("SMTP server does not support STARTTLS")
		}
		if err := client.StartTLS(&tls.Config{ServerName: s.cfg.SMTPHost, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("start SMTP TLS: %w", err)
		}
	}
	if s.cfg.SMTPUsername != "" {
		auth := smtp.PlainAuth("", s.cfg.SMTPUsername, s.cfg.SMTPPassword, s.cfg.SMTPHost)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP authentication failed: %w", err)
		}
	}
	if err := client.Mail(from.Address); err != nil {
		return fmt.Errorf("SMTP sender rejected: %w", err)
	}
	if err := client.Rcpt(recipient.Address); err != nil {
		return fmt.Errorf("SMTP recipient rejected: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP message rejected: %w", err)
	}
	if _, err := writer.Write(message); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("deliver SMTP message: %w", err)
	}
	return client.Quit()
}

func alternativeMessage(from, to *mail.Address, fromName, subject, plain, htmlBody string) ([]byte, error) {
	boundaryBytes := make([]byte, 18)
	if _, err := rand.Read(boundaryBytes); err != nil {
		return nil, fmt.Errorf("generate email boundary: %w", err)
	}
	boundary := hex.EncodeToString(boundaryBytes)
	var out bytes.Buffer
	_, _ = fmt.Fprintf(&out, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n", (&mail.Address{Name: fromName, Address: from.Address}).String(), to.String(), mime.QEncoding.Encode("UTF-8", subject), boundary)
	if err := writeQuotedPrintablePart(&out, boundary, "text/plain", plain); err != nil {
		return nil, err
	}
	if err := writeQuotedPrintablePart(&out, boundary, "text/html", htmlBody); err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintf(&out, "--%s--\r\n", boundary)
	return out.Bytes(), nil
}

func writeQuotedPrintablePart(out *bytes.Buffer, boundary, contentType, body string) error {
	_, _ = fmt.Fprintf(out, "--%s\r\nContent-Type: %s; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, contentType)
	writer := quotedprintable.NewWriter(out)
	if _, err := io.WriteString(writer, body+"\r\n"); err != nil {
		return err
	}
	return writer.Close()
}

var emailTemplates = map[string]string{
	"verification":   `<!doctype html><html lang="bn"><meta charset="utf-8"><body style="margin:0;background:#f4f3ed;font-family:Arial,sans-serif;color:#26332d"><main style="max-width:560px;margin:32px auto;background:#fff;border:1px solid #e1e5df"><header style="padding:24px 32px;background:#174b3a;color:#fff;font-size:20px;font-weight:bold">আইন অন্বেশন</header><section style="padding:32px"><h1 style="font-size:23px">আপনার ইমেইল যাচাই করুন</h1><p>আইন অন্বেশনে নিবন্ধনের জন্য ধন্যবাদ। আপনার ইমেইল ঠিকানা যাচাই করতে নিচের কোডটি ব্যবহার করুন।</p><p style="padding:18px;text-align:center;background:#f5f6f1;color:#174b3a;font-size:30px;font-weight:bold;letter-spacing:7px">{{.Code}}</p><p>কোডটি {{.Minutes}} মিনিট পর্যন্ত বৈধ এবং একবারই ব্যবহার করা যাবে। নিরাপত্তার জন্য কাউকে এই কোডটি জানাবেন না।</p></section></main></body></html>`,
	"email-change":   `<!doctype html><html lang="bn"><meta charset="utf-8"><body style="margin:0;background:#f4f3ed;font-family:Arial,sans-serif;color:#26332d"><main style="max-width:560px;margin:32px auto;background:#fff;border:1px solid #e1e5df"><header style="padding:24px 32px;background:#174b3a;color:#fff;font-size:20px;font-weight:bold">আইন অন্বেশন</header><section style="padding:32px"><h1 style="font-size:23px">নতুন ইমেইল ঠিকানা যাচাই করুন</h1><p>আপনার অ্যাকাউন্টে নতুন ইমেইল ঠিকানা যোগ করার অনুরোধ করা হয়েছে। যাচাই সম্পন্ন করতে নিচের কোডটি ব্যবহার করুন।</p><p style="padding:18px;text-align:center;background:#f5f6f1;color:#174b3a;font-size:30px;font-weight:bold;letter-spacing:7px">{{.Code}}</p><p>কোডটি {{.Minutes}} মিনিট পর্যন্ত বৈধ এবং একবারই ব্যবহার করা যাবে।</p></section></main></body></html>`,
	"password-reset": `<!doctype html><html lang="bn"><meta charset="utf-8"><body style="margin:0;background:#f4f3ed;font-family:Arial,sans-serif;color:#26332d"><main style="max-width:560px;margin:32px auto;background:#fff;border:1px solid #e1e5df"><header style="padding:24px 32px;background:#174b3a;color:#fff;font-size:20px;font-weight:bold">আইন অন্বেশন</header><section style="padding:32px"><h1 style="font-size:23px">পাসওয়ার্ড পরিবর্তনের অনুরোধ</h1><p>আপনার আইন অন্বেশন অ্যাকাউন্টের পাসওয়ার্ড পরিবর্তনের অনুরোধ গ্রহণ করা হয়েছে।</p><p style="margin:28px 0"><a href="{{.Link}}" style="padding:13px 22px;background:#174b3a;color:#fff;text-decoration:none">পাসওয়ার্ড পরিবর্তন করুন</a></p><p>লিংকটি {{.Minutes}} মিনিট পর্যন্ত বৈধ এবং একবারই ব্যবহার করা যাবে। আপনি অনুরোধটি না করলে এই ইমেইল উপেক্ষা করুন।</p></section></main></body></html>`,
	"notice":         `<!doctype html><html lang="bn"><meta charset="utf-8"><body style="margin:0;background:#f4f3ed;font-family:Arial,sans-serif;color:#26332d"><main style="max-width:560px;margin:32px auto;background:#fff;border:1px solid #e1e5df"><header style="padding:24px 32px;background:#174b3a;color:#fff;font-size:20px;font-weight:bold">আইন অন্বেশন</header><section style="padding:32px"><h1 style="font-size:23px">{{.Heading}}</h1><p>{{.Message}}</p><p style="color:#768078">আপনি এই কার্যক্রমটি না করে থাকলে অ্যাকাউন্টের নিরাপত্তা পর্যালোচনা করুন।</p></section></main></body></html>`,
}

func renderHTML(name string, data map[string]string) (string, error) {
	source, ok := emailTemplates[name]
	if !ok {
		return "", fmt.Errorf("unknown email template")
	}
	t, err := template.New(name).Parse(source)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := t.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}
