package email

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
)

func TestVerificationTemplateEscapesDynamicCode(t *testing.T) {
	body, err := renderHTML("verification", map[string]string{"Code": "<b>123456</b>", "Minutes": "5"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "<b>123456</b>") || !strings.Contains(body, "&lt;b&gt;123456&lt;/b&gt;") {
		t.Fatal("email template did not escape user-provided data")
	}
}

func TestAlternativeMessageIncludesPlainAndHTMLParts(t *testing.T) {
	from := &mail.Address{Name: "আইন অন্বেশন", Address: "no-reply@example.com"}
	to := &mail.Address{Address: "reader@example.com"}
	message, err := alternativeMessage(from, to, from.Name, "ইমেইল যাচাই", "একটি কোড", "<p>একটি কোড</p>")
	if err != nil {
		t.Fatal(err)
	}
	mailMessage, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(mailMessage.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatal("email message is missing a required alternative part")
	}
	reader := multipart.NewReader(mailMessage.Body, params["boundary"])
	want := map[string]string{"text/plain": "একটি কোড", "text/html": "<p>একটি কোড</p>"}
	for len(want) > 0 {
		part, err := reader.NextPart()
		if err != nil {
			t.Fatalf("read email part: %v", err)
		}
		contentType, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := io.ReadAll(quotedprintable.NewReader(part))
		if err != nil {
			t.Fatal(err)
		}
		body, ok := want[contentType]
		if !ok || !strings.Contains(string(decoded), body) {
			t.Fatalf("unexpected or invalid email part %q: %q", contentType, decoded)
		}
		delete(want, contentType)
	}
}
