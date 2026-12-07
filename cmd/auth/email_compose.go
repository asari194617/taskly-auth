package main

import (
	"embed"
	"errors"
	"fmt"
	"html"
	"strings"
	"text/template"
	"time"
)

type authCodePurpose string

const (
	loginCodePurpose             authCodePurpose = "login"
	securityCodePurpose          authCodePurpose = "security"
	emailVerificationCodePurpose authCodePurpose = "email_verification"
)

type composedEmail struct {
	subject string
	html    string
	text    string
}

// Authentication codes are inserted into the message inside this process.
// No code or destination address is sent to the shared email-compose service.
func composeAuthCode(locale, email, code string, purpose authCodePurpose) (composedEmail, error) {
	if !validEmail(email) || !validTOTPCode(code) {
		return composedEmail{}, errors.New("invalid auth email")
	}
	if locale != "en" {
		locale = "ja"
	}
	type copy struct{ subject, label, intro string }
	var content copy
	switch purpose {
	case loginCodePurpose:
		return composeLoginCodeMail(locale, email, code, time.Now())
	case securityCodePurpose:
		if locale == "en" {
			content = copy{"Your security verification code", "Verification code:", "Enter this code to confirm a change to your authentication settings."}
		} else {
			content = copy{"認証設定の確認コード", "確認コード:", "認証設定の変更を確認するため、以下のコードを入力してください。"}
		}
	case emailVerificationCodePurpose:
		if locale == "en" {
			content = copy{"Verify your email address", "Verification code:", "Enter this code to verify your email address."}
		} else {
			content = copy{"メールアドレスの確認コード", "確認コード:", "メールアドレスを確認するため、以下のコードを入力してください。"}
		}
	default:
		return composedEmail{}, errors.New("invalid auth email purpose")
	}
	var greeting, expiry, noShare string
	if locale == "en" {
		greeting = "Hi " + email
		expiry = "This code expires in 10 minutes. If you didn't request it, you can ignore this email."
		noShare = "Do not share this code with anyone."
	} else {
		greeting = email + " さん"
		expiry = "このコードは10分で期限切れになります。心当たりがない場合はこのメールを無視してください。"
		noShare = "このコードを他人と共有しないでください。"
	}
	paragraphs := []string{greeting, content.intro, content.label + " " + code, expiry, noShare}
	escaped := make([]string, len(paragraphs))
	for i, paragraph := range paragraphs {
		escaped[i] = "<p>" + html.EscapeString(paragraph) + "</p>"
	}
	return composedEmail{
		subject: content.subject,
		html:    fmt.Sprintf("<!doctype html><html lang=%q><body>%s</body></html>", locale, strings.Join(escaped, "")),
		text:    strings.Join(paragraphs, "\n\n"),
	}, nil
}

//go:embed templates/login-code/*
var loginCodeTemplateFiles embed.FS

var loginCodeTemplates = template.Must(template.ParseFS(loginCodeTemplateFiles, "templates/login-code/*"))

type loginCodeTemplateData struct {
	Email         string
	Code          string
	ExpiryMinutes int
	SentAt        string
}

func composeLoginCodeMail(locale, email, code string, now time.Time) (composedEmail, error) {
	data := loginCodeTemplateData{
		Email: email, Code: code, ExpiryMinutes: loginCodeExpiryMinutes,
		SentAt: now.In(time.FixedZone("JST", 9*60*60)).Format("2006/01/02 15:04"),
	}
	var content composedEmail
	for _, part := range []struct {
		extension string
		output    *string
	}{
		{".subject", &content.subject},
		{".txt", &content.text},
		{".html", &content.html},
	} {
		fields := data
		if part.extension == ".html" {
			// Keep the original email-client markup and escape user data in its HTML text nodes.
			fields.Email = html.EscapeString(data.Email)
		}
		var output strings.Builder
		if err := loginCodeTemplates.ExecuteTemplate(&output, locale+part.extension, fields); err != nil {
			return composedEmail{}, err
		}
		*part.output = strings.TrimSpace(output.String())
	}
	return content, nil
}
