package agent

import (
	"context"

	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// repliesAtOnce bounds the reply requests in flight: a decoy past it gives its
// scripted answer at once, so a flood of connections never queues on the
// manager's model.
const repliesAtOnce = 8

// newReplier asks the manager for decoy replies (listener.Replier).
func newReplier(ctx context.Context, client *wire.Client, credential string) listener.Replier {
	slots := make(chan struct{}, repliesAtOnce)
	return func(surface, session, input string, persona map[string]string) (string, bool) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return "", false
		}
		c, cancel := context.WithTimeout(ctx, wire.ReplyTimeout)
		defer cancel()
		text, err := client.Reply(c, credential, wire.ReplyRequest{Surface: surface, Session: session, Input: input, Persona: persona})
		return text, err == nil && text != ""
	}
}
