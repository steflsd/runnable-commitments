// CLEAN fixture (Go): deterministic regex redactor, no model. Must PASS
// no-llm-in-redactor — same rule set, different language, no per-language rules.
package sanitize

import "regexp"

var otp = regexp.MustCompile(`(?:^|\D)\d{6}(?:\D|$)`)

func Sanitize(s string) string {
	return otp.ReplaceAllString(s, "[REDACTED_OTP]")
}
