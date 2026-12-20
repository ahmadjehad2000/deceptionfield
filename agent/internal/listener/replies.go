package listener

import (
	"strings"
	"unicode/utf8"
)

// Replies written by the manager's self-hosted model (docs/llm-replies.md).
// With research capture, and when the manager says it writes them, a decoy
// asks for a reply where a script would answer the same thing every time:
// the fake shell's unknown commands, the HTTP decoy's unknown paths, the
// POP3 mailbox's messages and the AI decoys' completions. The manager has
// three seconds; without an answer the decoy gives its scripted one. A
// conversation asks at most repliesPerConv times, and its event says how
// many replies were generated (the fact `generated`, or the HTTP detail's
// `generated`).

// Replier asks for one reply: the surface (shell, http, pop3, ai-api), a
// conversation id, the input and a few facts of the decoy it plays. ok is
// false when there is none.
type Replier func(surface, session, input string, persona map[string]string) (text string, ok bool)

const (
	repliesPerConv = 24
	replyInputMax  = 2048
	replyTextMax   = 16 << 10
)

type replierBox struct{ r Replier }

// SetReplier installs the replier, or removes it with nil.
func (e *Engine) SetReplier(r Replier) {
	if r == nil {
		e.replier.Store(nil)
		return
	}
	e.replier.Store(&replierBox{r: r})
}

func (e *Engine) replierFor(research bool) Replier {
	if e == nil || !research {
		return nil
	}
	if b := e.replier.Load(); b != nil {
		return b.r
	}
	return nil
}

// replyState is one conversation's replies: its id, how many it asked for
// and how many came back.
type replyState struct {
	id        string
	asked     int
	generated int
}

func (rs *replyState) ask(r Replier, surface, input string, persona map[string]string) (string, bool) {
	if r == nil || rs.asked >= repliesPerConv {
		return "", false
	}
	rs.asked++
	if rs.id == "" {
		rs.id = newUUID()
	}
	if len(input) > replyInputMax {
		input = input[:replyInputMax]
	}
	text, ok := r(surface, rs.id, input, persona)
	text = cleanReply(text)
	if !ok || strings.TrimSpace(text) == "" {
		return "", false
	}
	rs.generated++
	return text, true
}

// reply asks for a reply in a protocol conversation.
func (cv *conv) reply(e *Engine, surface, input string, persona map[string]string) (string, bool) {
	return cv.replies.ask(e.replierFor(cv.research), surface, input, persona)
}

// cleanReply keeps printable text, line ends and tabs, at most replyTextMax
// bytes of valid UTF-8.
func cleanReply(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= replyTextMax {
			break
		}
		if r == utf8.RuneError || (r < 0x20 && r != '\n' && r != '\t' && r != '\r') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
