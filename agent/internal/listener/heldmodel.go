package listener

import (
	"fmt"
	"strings"
	"time"
)

// How the model servers answer a prompt: word by word when they are asked to,
// and in the time they say it took.

// said are an answer's words, each with the space before it.
func said(text string) []string {
	var out []string
	for i, word := range strings.SplitAfter(text, " ") {
		if word != "" && (i == 0 || len(out) < 400) {
			out = append(out, word)
		} else if word != "" {
			out[len(out)-1] += word
		}
	}
	return out
}

func (w *webState) ollamaSays(cv *conv, h hit, p promptBody, m heldModel, chat bool) webReply {
	empty := argText(p.Prompt) == "" && len(p.Messages) == 0
	began := time.Now()
	text := ""
	if !empty {
		text = w.complete(cv, h, p)
	}
	words := said(text)
	line := func(text, more string) string {
		piece := `"response":` + jsonString(text)
		if chat {
			piece = `"message":{"role":"assistant","content":` + jsonString(text) + `}`
		}
		return fmt.Sprintf(`{"model":%s,"created_at":"%s",%s,%s}`, jsonString(p.Model), time.Now().UTC().Format(time.RFC3339Nano), piece, more)
	}
	if empty { // Ollama loads the model and says so.
		cv.wait(cv.pace(900))
		return jsonReply(200, line("", `"done":true,"done_reason":"load"`))
	}
	each := cv.pace(28)
	first := cv.pace(260)
	asked := 11
	for _, msg := range p.Messages {
		asked += 4 + len(contentText(msg.Content))/4
	}
	asked += len(argText(p.Prompt)) / 4
	end := func(ahead time.Duration) string { // ahead is what is still to be waited.
		answering := each * time.Duration(len(words))
		return fmt.Sprintf(`"done":true,"done_reason":"stop","total_duration":%d,"load_duration":%d,"prompt_eval_count":%d,"prompt_eval_duration":%d,"eval_count":%d,"eval_duration":%d`,
			time.Since(began)+ahead, 11000000+began.UnixNano()%9000000, asked, first*3/4, len(words)+1, answering)
	}
	if p.Stream != nil && !*p.Stream {
		cv.wait(first + each*time.Duration(len(words)))
		return jsonReply(200, line(text, end(0)))
	}
	cv.wait(first)
	reply := webReply{status: 200, ctype: "application/x-ndjson", pause: each}
	for _, word := range words {
		reply.parts = append(reply.parts, line(word, `"done":false`)+"\n")
	}
	reply.parts = append(reply.parts, line("", end(each*time.Duration(len(words))))+"\n")
	return reply
}

// notServed is what vLLM says of a model it does not serve.
func notServed(p *Persona, model string) (webReply, bool) {
	if model == "" || model == p.Served {
		return webReply{}, false
	}
	return jsonReply(404, fmt.Sprintf(`{"object":"error","message":"The model `+"`%s`"+` does not exist.","type":"NotFoundError","param":null,"code":404}`, jsonSafe(model))), true
}

func (w *webState) openAIStream(cv *conv, h hit, p promptBody) webReply {
	id, at := "chatcmpl-"+strings.ReplaceAll(newUUID(), "-", ""), time.Now().Unix()
	line := func(delta, end string) string {
		return fmt.Sprintf(`data: {"id":"%s","object":"chat.completion.chunk","created":%d,"model":%s,"choices":[{"index":0,"delta":%s,"logprobs":null,"finish_reason":%s}]}`+"\n\n",
			id, at, jsonString(p.Model), delta, end)
	}
	words := said(w.complete(cv, h, p))
	cv.wait(cv.pace(260))
	reply := webReply{status: 200, ctype: "text/event-stream; charset=utf-8", pause: cv.pace(24), parts: []string{line(`{"role":"assistant","content":""}`, "null")}}
	for _, word := range words {
		reply.parts = append(reply.parts, line(`{"content":`+jsonString(word)+`}`, "null"))
	}
	reply.parts = append(reply.parts, line(`{"content":""}`, `"stop"`), "data: [DONE]\n\n")
	return reply
}
