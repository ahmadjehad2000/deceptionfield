package listener

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What the web decoys remember of one visitor (visitor.go): a model they
// copied, a container they made, an index they wiped. What a decoy says it did
// is there when it is asked again, and what it cannot have done (fetch from a
// server of the visitor's) fails as it does on a host without a way out.

// words is what a host without a way out says of a name or an address.
func noWayTo(where string) string {
	host, port := where, "443"
	if h, p, ok := strings.Cut(where, ":"); ok {
		host, port = h, p
	}
	if isAddress(host) {
		return "dial tcp " + host + ":" + port + ": connect: network is unreachable"
	}
	return "dial tcp: lookup " + host + " on 127.0.0.53:53: server misbehaving"
}

func isAddress(host string) bool {
	return host != "" && strings.Trim(host, "0123456789.") == "" && strings.Count(host, ".") == 3
}

// --- Ollama -------------------------------------------------------------------------------------------------------

type ollamaHeld struct {
	gone map[string]bool
	made []heldModel
}

type heldModel struct {
	ollamaModel
	at time.Time
}

// ollamaName is a model's full name: with its tag.
func ollamaName(name string) string {
	if i := strings.LastIndex(name, "/"); name != "" && !strings.Contains(name[i+1:], ":") {
		return name + ":latest"
	}
	return name
}

// ollamaHas are the models this visitor finds: the persona's without those
// they deleted, then those they added.
func (v *visitor) ollamaHas(p *Persona) []heldModel {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []heldModel
	if v.models != nil {
		out = append(out, v.models.made...)
		slices.Reverse(out) // The newest first, as Ollama lists them.
	}
	for i, m := range ollamaModels[p.Models] {
		if v.models == nil || !v.models.gone[m.name] {
			out = append(out, heldModel{m, p.Pulled.Add(time.Duration(i) * (18*24*time.Hour + 3*time.Hour))})
		}
	}
	return out
}

func (v *visitor) ollamaModel(p *Persona, name string) (heldModel, bool) {
	name = ollamaName(name)
	for _, m := range v.ollamaHas(p) {
		if strings.EqualFold(m.name, name) {
			return m, true
		}
	}
	return heldModel{}, false
}

// ollamaAdd gives the visitor one more model; false when they have enough.
func (v *visitor) ollamaAdd(m ollamaModel) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.models == nil {
		v.models = &ollamaHeld{gone: map[string]bool{}}
	}
	v.models.made = slices.DeleteFunc(v.models.made, func(one heldModel) bool { return one.name == m.name })
	if len(v.models.made) >= visitorRows {
		return false
	}
	v.models.made = append(v.models.made, heldModel{m, time.Now().UTC()})
	return true
}

func (v *visitor) ollamaDrop(name string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.models == nil {
		v.models = &ollamaHeld{gone: map[string]bool{}}
	}
	v.models.made = slices.DeleteFunc(v.models.made, func(one heldModel) bool { return one.name == name })
	if len(v.models.gone) < visitorRows {
		v.models.gone[name] = true
	}
}

func ollamaRow(m heldModel) string {
	return fmt.Sprintf(`{"name":%s,"model":%[1]s,"modified_at":"%s","size":%d,"digest":"%s","details":%s}`,
		jsonString(m.name), m.at.Format(time.RFC3339Nano), m.size, m.digest, m.details())
}

func (m heldModel) details() string {
	return fmt.Sprintf(`{"parent_model":"","format":"gguf","family":"%[1]s","families":["%[1]s"],"parameter_size":"%[2]s","quantization_level":"Q4_K_M"}`, m.family, m.params)
}

// ollamaPull answers a download. Ollama's own library is taken to be reached
// through the company's mirror; a registry the visitor names is not.
func (v *visitor) ollamaPull(cv *conv, name string, stream bool) webReply {
	full := ollamaName(name)
	registry, _, own := strings.Cut(full, "/")
	if own && strings.ContainsAny(registry, ".:") || registry == "localhost" {
		_, rest, _ := strings.Cut(full, "/")
		repo, tag := rest[:strings.LastIndex(rest, ":")], rest[strings.LastIndex(rest, ":")+1:]
		wrong := `{"error":` + jsonString(`pull model manifest: Get "https://`+registry+`/v2/`+repo+`/manifests/`+tag+`": `+noWayTo(registry)) + `}`
		if stream {
			return webReply{status: 200, ctype: "application/x-ndjson", parts: []string{`{"status":"pulling manifest"}` + "\n", wrong + "\n"}, pause: cv.pace(400)}
		}
		return jsonReply(500, wrong)
	}
	d := cv.persona().stream("pulled/" + full)
	m, have := v.ollamaModel(cv.persona(), full)
	if !have {
		m.ollamaModel = ollamaModel{name: full, family: ollamaFamily(full), params: d.pick([]string{"3.2B", "7.2B", "8.0B"}), size: int64(1_900_000_000 + d.n(1<<30)*3), digest: d.hex(32)}
		v.ollamaAdd(m.ollamaModel)
	}
	if !stream {
		cv.wait(cv.pace(2500))
		return jsonReply(200, `{"status":"success"}`)
	}
	parts := []string{`{"status":"pulling manifest"}` + "\n"}
	if short := m.digest[:12]; !have {
		for _, percent := range []int64{3, 21, 44, 68, 90, 100} {
			parts = append(parts, fmt.Sprintf(`{"status":"pulling %s","digest":"sha256:%s","total":%d,"completed":%d}`+"\n", short, m.digest, m.size, m.size/100*percent+m.size%100*percent/100))
		}
	}
	return webReply{status: 200, ctype: "application/x-ndjson", pause: cv.pace(700),
		parts: append(parts, `{"status":"verifying sha256 digest"}`+"\n", `{"status":"writing manifest"}`+"\n", `{"status":"success"}`+"\n")}
}

func ollamaFamily(name string) string {
	name = strings.ToLower(name)
	for _, f := range []string{"llama", "qwen2", "gemma2", "gemma", "phi3", "mistral", "deepseek2", "starcoder2", "nomic-bert"} {
		if strings.Contains(name, strings.TrimRight(f, "23")) {
			return f
		}
	}
	return "llama"
}

// --- Docker -------------------------------------------------------------------------------------------------------

type dockerHeld struct {
	made   []*heldContainer
	gone   map[string]bool // ids of the persona's that this visitor removed
	images []string
	execs  map[string][2]string // an exec's id: the container's, and its command
}

type heldContainer struct {
	dockerContainer
	started time.Time
	said    string // what its command printed
}

// over says whether the container's command has ended: there is nothing in it
// that goes on.
func (c *heldContainer) over() bool {
	return !c.started.IsZero() && time.Since(c.started) > 2*time.Second
}

func (v *visitor) dockers() *dockerHeld {
	if v.docker == nil {
		v.docker = &dockerHeld{gone: map[string]bool{}, execs: map[string][2]string{}}
	}
	return v.docker
}

// dockerImage is an image's name with its tag.
func dockerImage(name string) string {
	if i := strings.LastIndex(name, "/"); name != "" && !strings.ContainsAny(name[i+1:], ":@") {
		return name + ":latest"
	}
	return name
}

func (v *visitor) hasImage(p *Persona, name string) bool {
	if v.forgets { // They may have fetched it in another connection.
		return true
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.ContainsFunc(dockerContainers(p), func(c dockerContainer) bool { return dockerImage(c.image) == dockerImage(name) }) ||
		slices.Contains(v.dockers().images, dockerImage(name))
}

// dockerPull answers images/create: the public registry through the company's
// mirror, and no other.
func (v *visitor) dockerPull(cv *conv, query string) (int, string) {
	q, _ := url.ParseQuery(query)
	name, tag := q.Get("fromImage"), q.Get("tag")
	if tag != "" && !strings.ContainsAny(name[strings.LastIndex(name, "/")+1:], ":@") {
		name += ":" + tag
	}
	name = printable([]byte(dockerImage(name)), 200)
	if registry, _, ok := strings.Cut(name, "/"); ok && strings.ContainsAny(registry, ".:") && registry != "docker.io" {
		return 500, `{"message":` + jsonString(`Get "https://`+registry+`/v2/": `+noWayTo(registry)) + `}`
	}
	if name == "" {
		return 400, `{"message":"invalid reference format"}`
	}
	d := cv.persona().stream("docker-pull/" + name)
	from := strings.TrimPrefix(strings.TrimPrefix(name[:strings.LastIndexAny(name, ":@")], "docker.io/"), "library/")
	if !strings.Contains(from, "/") {
		from = "library/" + from
	}
	status := "Downloaded newer image for "
	if v.hasImage(cv.persona(), name) {
		status = "Image is up to date for "
	} else {
		cv.wait(cv.pace(1800))
		v.mu.Lock()
		if h := v.dockers(); len(h.images) < visitorRows {
			h.images = append(h.images, name)
		}
		v.mu.Unlock()
	}
	return 200, fmt.Sprintf(`{"status":"Pulling from %s","id":"%s"}`+"\r\n"+`{"status":"Digest: sha256:%s"}`+"\r\n"+`{"status":"Status: %s%s"}`+"\r\n",
		from, name[strings.LastIndexAny(name, ":@")+1:], d.hex(32), status, name)
}

// dockerFind is a container by its name, its id or the start of it.
func (v *visitor) dockerFind(p *Persona, ref string) (found *heldContainer, own bool) {
	if ref == "" {
		return nil, false
	}
	fits := func(c dockerContainer) bool { return strings.HasPrefix(c.id, ref) || c.name == ref }
	for _, c := range v.dockers().made {
		if fits(c.dockerContainer) {
			return c, true
		}
	}
	for _, c := range dockerContainers(p) {
		if fits(c) && !v.dockers().gone[c.id] {
			return &heldContainer{dockerContainer: c, started: c.created}, false
		}
	}
	return nil, false
}

// dockerRun is what a command prints in a container: in the decoy's own shell,
// which runs nothing and reaches nobody.
func dockerRun(p *Persona, id, command string) string {
	var unheard session // The command is on record already.
	for _, shell := range []string{"/bin/sh -c ", "sh -c ", "/bin/bash -c ", "bash -c "} {
		if rest, ok := strings.CutPrefix(command, shell); ok {
			command = rest
			break
		}
	}
	out, _ := newShell(id[:12], &unheard, p).run(command)
	return strings.ReplaceAll(out, "\r\n", "\n")
}

// dockerStream is text as the daemon frames what a container prints.
func dockerStream(text string) string {
	if text == "" {
		return ""
	}
	head := make([]byte, 8)
	head[0] = 1 // stdout
	binary.BigEndian.PutUint32(head[4:], uint32(len(text)))
	return string(head) + text
}

// dockerContainer answers /containers/REF/... and /exec/ID/...
func (v *visitor) dockerContainer(p *Persona, r *webRequest, path string) (status int, ctype, body string) {
	f := strings.Split(strings.Trim(path, "/"), "/")
	what := ""
	if len(f) > 2 {
		what = f[2]
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	held := v.dockers()
	if f[0] == "exec" && len(f) > 1 {
		e, ok := held.execs[f[1]]
		switch {
		case !ok:
			return 404, "application/json", `{"message":"No such exec instance: ` + jsonSafe(f[1]) + `"}`
		case what == "start":
			return 200, "application/vnd.docker.raw-stream", dockerStream(dockerRun(p, e[0], e[1]))
		}
		return 200, "application/json", fmt.Sprintf(`{"ID":"%s","Running":false,"ExitCode":0,"ContainerID":"%s","Pid":0}`, f[1], e[0])
	}
	if len(f) < 2 {
		return 404, "application/json", `{"message":"page not found"}`
	}
	c, own := v.dockerFind(p, f[1])
	if c == nil && v.forgets { // They may have made it in another connection.
		c, own = &heldContainer{dockerContainer: dockerContainer{id: strings.Repeat("0", 12), name: "x", created: time.Now()}, started: time.Now()}, true
		if what == "start" {
			return 204, "", ""
		}
	}
	if c == nil {
		return 404, "application/json", `{"message":"No such container: ` + jsonSafe(f[1]) + `"}`
	}
	switch {
	case r.method == "DELETE" && what == "":
		if own {
			held.made = slices.DeleteFunc(held.made, func(one *heldContainer) bool { return one == c })
		} else {
			held.gone[c.id] = true
		}
		return 204, "", ""
	case what == "start":
		if !c.started.IsZero() && !c.over() || !own {
			return 304, "", ""
		}
		c.started, c.said = time.Now().UTC(), dockerRun(p, c.id, c.command)
		return 204, "", ""
	case what == "stop" || what == "kill" || what == "restart" || what == "pause" || what == "unpause":
		return 204, "", ""
	case what == "wait":
		return 200, "application/json", `{"StatusCode":0}`
	case what == "logs" || what == "attach":
		return 200, "application/vnd.docker.raw-stream", dockerStream(c.said)
	case what == "exec":
		if own && (c.started.IsZero() || c.over()) {
			return 409, "application/json", `{"message":"container ` + c.id + ` is not running"}`
		}
		var spec struct{ Cmd any }
		json.Unmarshal(r.body, &spec)
		id := newDockerID()
		if len(held.execs) < visitorRows {
			held.execs[id] = [2]string{c.id, argText(spec.Cmd)}
		}
		return 201, "application/json", `{"Id":"` + id + `"}`
	case what == "json":
		state := dockerState(c, own)
		return 200, "application/json", fmt.Sprintf(`{"Id":"%s","Created":"%s","Path":%s,"Args":[],"State":%s,"Image":"sha256:%s","Name":"/%s","RestartCount":0,"Driver":"overlay2","Platform":"linux","HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"Config":{"Hostname":"%s","Env":%s,"Image":%s}}`,
			c.id, c.created.Format(time.RFC3339Nano), jsonString(c.command), state, c.imageID, c.name, c.id[:12], v.dockerEnv(p, c, own), jsonString(c.image))
	}
	return 404, "application/json", `{"message":"page not found"}`
}

// dockerEnv is what a container was started with. One of the persona's own has
// the leads in it, as applications get their sign-ins.
func (v *visitor) dockerEnv(p *Persona, c *heldContainer, own bool) string {
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	if all := dockerContainers(p); !own && len(all) > 0 && all[len(all)-1].id == c.id {
		for _, l := range v.leads {
			for _, row := range leadRows(l, "172.17.0.1") {
				env = append(env, strings.ToUpper(row[0])+"="+row[1])
			}
		}
	}
	out, _ := json.Marshal(env)
	return string(out)
}

func dockerState(c *heldContainer, own bool) string {
	status, running, ended := "running", true, "0001-01-01T00:00:00Z"
	switch {
	case own && c.started.IsZero():
		status, running = "created", false
	case own && c.over():
		status, running, ended = "exited", false, c.started.Add(900*time.Millisecond).Format(time.RFC3339Nano)
	}
	return fmt.Sprintf(`{"Status":"%s","Running":%t,"Paused":false,"Restarting":false,"OOMKilled":false,"Dead":false,"ExitCode":0,"Error":"","StartedAt":"%s","FinishedAt":"%s"}`,
		status, running, c.started.Format(time.RFC3339Nano), ended)
}

// dockerMake adds a container of an image the host has; "" for one it has not.
func (v *visitor) dockerMake(p *Persona, image, command, query string) (id, problem string) {
	if !v.hasImage(p, image) {
		return "", "No such image: " + dockerImage(image)
	}
	q, _ := url.ParseQuery(query)
	id = newDockerID()
	c := &heldContainer{dockerContainer: dockerContainer{name: strings.TrimPrefix(printable([]byte(q.Get("name")), 64), "/"), image: printable([]byte(image), 200),
		command: command, id: id, imageID: p.stream("docker-pull/" + dockerImage(image)).hex(32), created: time.Now().UTC()}}
	if c.name == "" {
		c.name = p.stream("docker-name/"+id).pick([]string{"eager", "quirky", "gifted", "nervous", "upbeat", "zen", "busy", "jolly"}) + "_" +
			p.stream("docker-who/"+id).pick([]string{"hopper", "curie", "turing", "darwin", "lamarr", "noether", "euler", "bohr"})
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if held := v.dockers(); len(held.made) < visitorRows {
		held.made = append(held.made, c)
	}
	return id, ""
}

// dockerList is containers/json: those that run, or every one with all=1.
func (v *visitor) dockerList(p *Persona, query string) string {
	q, _ := url.ParseQuery(query)
	all := q.Get("all") == "1" || strings.EqualFold(q.Get("all"), "true")
	v.mu.Lock()
	defer v.mu.Unlock()
	held := v.dockers()
	var rows []string
	for _, c := range slices.Backward(held.made) {
		state, status := "created", "Created"
		if c.over() {
			state, status = "exited", "Exited (0) "+dockerAgo(time.Since(c.started))+" ago"
		} else if !c.started.IsZero() {
			state, status = "running", "Up 1 second"
		}
		if all || state == "running" {
			rows = append(rows, dockerRow(c.dockerContainer, state, status))
		}
	}
	for _, c := range dockerContainers(p) {
		if !held.gone[c.id] {
			rows = append(rows, dockerRow(c, "running", fmt.Sprintf("Up %d days", max(2, int(time.Since(c.created).Hours()/24)))))
		}
	}
	return "[" + strings.Join(rows, ",") + "]"
}

func dockerAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d.Seconds())) + " seconds"
	case d < 2*time.Minute:
		return "About a minute"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + " minutes"
	case d < 2*time.Hour:
		return "About an hour"
	}
	return strconv.Itoa(int(d.Hours())) + " hours"
}

func (v *visitor) dockerImages(p *Persona) string {
	base := strings.TrimSuffix(dockerImages(p), "]")
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, name := range v.dockers().images {
		d := p.stream("docker-pull/" + name)
		base += fmt.Sprintf(`,{"Containers":-1,"Created":%d,"Id":"sha256:%s","Labels":null,"ParentId":"","RepoTags":[%s],"SharedSize":-1,"Size":%d}`,
			p.Pulled.Unix(), d.hex(32), jsonString(name), 4000000+d.n(90000000))
	}
	return base + "]"
}

// --- Elasticsearch ------------------------------------------------------------------------------------------------

type searchHeld struct {
	gone map[string]bool
	made []*heldIndex
	size int
}

type heldIndex struct {
	esIndex
	rows [][2]string // id, document
}

func (v *visitor) searches() *searchHeld {
	if v.search == nil {
		v.search = &searchHeld{gone: map[string]bool{}}
	}
	return v.search
}

// searchHas are the indices this visitor finds.
func (v *visitor) searchHas(p *Persona) []esIndex {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []esIndex
	for _, i := range esIndices(p) {
		if !v.searches().gone[i.name] {
			out = append(out, i)
		}
	}
	for _, i := range v.searches().made {
		one := i.esIndex
		one.docs = len(i.rows)
		one.bytes = int64(225 + 3800*min(one.docs, 1) + one.docs*400)
		out = append(out, one)
	}
	return out
}

// searchDrop deletes the indices a pattern names; how many there were.
func (v *visitor) searchDrop(p *Persona, pattern string) int {
	n := 0
	for _, i := range v.searchHas(p) {
		if esNamed(pattern, i.name) {
			n++
			v.mu.Lock()
			v.search.made = slices.DeleteFunc(v.search.made, func(one *heldIndex) bool { return one.name == i.name })
			v.search.gone[i.name] = true
			v.mu.Unlock()
		}
	}
	return n
}

// esNamed says whether an index name fits a request's: a list, with stars.
func esNamed(pattern, name string) bool {
	for _, one := range strings.Split(pattern, ",") {
		if one == "_all" || one == "*" || one == name {
			return true
		}
		if before, after, ok := strings.Cut(one, "*"); ok && len(name) >= len(before)+len(after) && strings.HasPrefix(name, before) && strings.HasSuffix(name, after) {
			return true
		}
	}
	return false
}

// searchPut makes an index, and a document in it when doc is not "".
func (v *visitor) searchPut(p *Persona, name, id, doc string) (made *heldIndex, isNew bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	held := v.searches()
	at := slices.IndexFunc(held.made, func(i *heldIndex) bool { return i.name == name })
	if at < 0 {
		if len(held.made) >= visitorRows {
			return &heldIndex{esIndex: esIndex{name: name}}, true
		}
		d := p.stream(fmt.Sprintf("es-made/%s/%d", name, time.Now().UnixNano()))
		held.made = append(held.made, &heldIndex{esIndex: esIndex{name: name, uuid: d.id(22)}})
		at, isNew = len(held.made)-1, true
		delete(held.gone, name)
	}
	made = held.made[at]
	if doc != "" && held.size+len(doc) <= visitorText && len(made.rows) < 100 {
		held.size += len(doc)
		if k := slices.IndexFunc(made.rows, func(r [2]string) bool { return r[0] == id }); k >= 0 {
			made.rows[k][1] = doc
		} else {
			made.rows = append(made.rows, [2]string{id, doc})
		}
	}
	return made, isNew
}

// searchRows are the documents a visitor put in an index; nil for an index
// that is not theirs.
func (v *visitor) searchRows(name string) ([][2]string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, i := range v.searches().made {
		if i.name == name {
			return slices.Clone(i.rows), true
		}
	}
	return nil, false
}

// --- ComfyUI ------------------------------------------------------------------------------------------------------

type comfyJob struct {
	id     string
	number int
	at     time.Time
	prompt string
}

// comfyAdd queues a workflow: its id and its place.
func (v *visitor) comfyAdd(prompt string) comfyJob {
	v.mu.Lock()
	defer v.mu.Unlock()
	j := comfyJob{id: newUUID(), number: 1, at: time.Now(), prompt: "{}"}
	if n := len(v.jobs); n > 0 {
		j.number = v.jobs[n-1].number + 1
	}
	if len(prompt) <= visitorText/visitorRows && json.Valid([]byte(prompt)) {
		j.prompt = prompt
	}
	if v.jobs = append(v.jobs, j); len(v.jobs) > visitorRows {
		v.jobs = v.jobs[1:]
	}
	return j
}

// comfyTakes is how long a workflow stays in the queue before it fails: the
// decoy has no picture to give, and a card without room for one is common.
const comfyTakes = 14 * time.Second

func (v *visitor) comfyQueue() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var rows []string
	for _, j := range v.jobs {
		if time.Since(j.at) < comfyTakes {
			rows = append(rows, fmt.Sprintf(`[%d,"%s",%s,{},[]]`, j.number, j.id, j.prompt))
		}
	}
	if len(rows) == 0 {
		return `{"queue_running":[],"queue_pending":[]}`
	}
	return `{"queue_running":[` + rows[0] + `],"queue_pending":[` + strings.Join(rows[1:], ",") + `]}`
}

func (v *visitor) comfyHistory(id string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var rows []string
	for _, j := range v.jobs {
		if time.Since(j.at) >= comfyTakes && (id == "" || id == j.id) {
			at := j.at.UnixMilli()
			rows = append(rows, fmt.Sprintf(`"%[1]s":{"prompt":[%[2]d,"%[1]s",%[3]s,{},[]],"outputs":{},"status":{"status_str":"error","completed":false,"messages":[["execution_start",{"prompt_id":"%[1]s","timestamp":%[4]d}],["execution_error",{"prompt_id":"%[1]s","node_type":"KSampler","exception_message":"Allocation on device 0 would exceed allowed memory. (out of memory)","exception_type":"torch.OutOfMemoryError","timestamp":%[5]d}]]}}`,
				j.id, j.number, j.prompt, at, at+comfyTakes.Milliseconds()))
		}
	}
	return "{" + strings.Join(rows, ",") + "}"
}
