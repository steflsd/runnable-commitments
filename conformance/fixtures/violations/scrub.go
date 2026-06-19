// VIOLATION fixture (Go). Same Inv-5 break in a different language — proves the
// signatures are language-neutral. Must trigger no-llm-in-redactor (FAIL) via "openai".
package scrub

import openai "github.com/sashabaranov/go-openai"

func Scrub(text string) string {
	client := openai.NewClient("sk-key")
	resp, _ := client.CreateChatCompletion(reqFor(text))
	return resp.Choices[0].Message.Content
}
