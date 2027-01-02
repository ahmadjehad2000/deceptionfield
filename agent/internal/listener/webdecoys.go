package listener

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// --- Elasticsearch (port 9200) ---------------------------------------------------------------------------------
//
// Without research capture it answers as a cluster with security on: every
// request but the root needs a sign-in, and none succeeds. With it, it
// answers as an open 7.17 cluster: indices are listed and searches return a
// few documents, which is what data thieves and ransom bots look for.

// esBuilds are the Lucene version, the oldest wire and index versions, the
// commit and the build date of each Elasticsearch release a persona may claim,
// as its own library says them (the manifest of org.elasticsearch:elasticsearch
// on Maven Central).
var esBuilds = map[string][5]string{
	"7.17.18": {"8.11.1", "6.8.0", "6.0.0-beta1", "8682172c2130b9a411b1bd5ff37c9792367de6b0", "2024-02-02T12:04:59.691750271Z"},
	"7.17.22": {"8.11.3", "6.8.0", "6.0.0-beta1", "38e9ca2e81304a821c50862dafab089ca863944b", "2024-06-06T07:35:17.876121680Z"},
	"8.11.4":  {"9.8.0", "7.17.0", "7.0.0", "da06c53fd49b7e676ccf8a32d6655c5155c16d81", "2024-01-08T10:05:08.438562403Z"},
	"8.13.4":  {"9.10.0", "7.17.0", "7.0.0", "da95df118650b55a500dcc181889ac35c6d8da7c", "2024-05-06T22:04:45.107454559Z"},
	"8.15.2":  {"9.11.1", "7.17.0", "7.0.0", "98adf7bf6bb69b66ab95b761c9e5aadb0bb059a3", "2024-09-19T10:06:03.564235954Z"},
}

// esRoot is GET / of the persona's node.
func esRoot(p *Persona) string {
	b := esBuilds[p.Elastic]
	return fmt.Sprintf("{\n  \"name\" : \"%s\",\n  \"cluster_name\" : \"%s\",\n  \"cluster_uuid\" : \"%s\",\n  \"version\" : {\n"+
		"    \"number\" : \"%s\",\n    \"build_flavor\" : \"default\",\n    \"build_type\" : \"deb\",\n    \"build_hash\" : \"%s\",\n"+
		"    \"build_date\" : \"%s\",\n    \"build_snapshot\" : false,\n    \"lucene_version\" : \"%s\",\n"+
		"    \"minimum_wire_compatibility_version\" : \"%s\",\n    \"minimum_index_compatibility_version\" : \"%s\"\n  },\n"+
		"  \"tagline\" : \"You Know, for Search\"\n}\n",
		p.ESNode, p.ESCluster, base64.RawURLEncoding.EncodeToString([]byte(p.ESUUID))[:22], p.Elastic,
		b[3], b[4], b[0], b[1], b[2])
}

func serveElasticsearch(cv *conv, h hit) *wire.Detail {
	seen := h.visitor()
	return serveWeb(cv, "elasticsearch", "", func(r *webRequest, w *webState) webReply {
		reply := webReply{status: 200, ctype: "application/json; charset=UTF-8",
			headers: []string{"X-elastic-product: Elasticsearch"}}
		if !cv.research {
			if r.path == "/" && w.cred == nil {
				reply.status, reply.body = 401, `{"error":{"root_cause":[{"type":"security_exception","reason":"missing authentication credentials for REST request [/]","header":{"WWW-Authenticate":["Basic realm=\"security\" charset=\"UTF-8\"","ApiKey"]}}],"type":"security_exception","reason":"missing authentication credentials for REST request [/]"},"status":401}`
			} else {
				reply.status, reply.body = 401, `{"error":{"root_cause":[{"type":"security_exception","reason":"unable to authenticate user"}],"type":"security_exception","reason":"unable to authenticate user"},"status":401}`
			}
			reply.headers = append(reply.headers, `WWW-Authenticate: Basic realm="security" charset="UTF-8"`)
			return reply
		}
		w.s.loggedIn = true
		w.s.command(r.method + " " + r.path + query(r))
		body := string(r.body)
		for _, u := range urlsIn(body) {
			w.s.url(u)
		}
		switch {
		case strings.Contains(body, `"script"`) && (strings.Contains(body, "Runtime") || strings.Contains(body, "exec")):
			w.s.exploit = "elasticsearch-script-exec"
		case r.method == "DELETE" && r.path != "/":
			w.s.exploit = "elasticsearch-wipe"
		case strings.Contains(r.path, "_search") || strings.Contains(r.path, "_scroll") || strings.Contains(r.path, "_msearch"):
			if w.s.exploit == "" {
				w.s.exploit = "elasticsearch-data-dump"
			}
		}
		has := seen.searchHas(cv.persona())
		name, rest, _ := strings.Cut(strings.Trim(r.path, "/"), "/")
		own, mine := seen.searchRows(name)
		there := slices.ContainsFunc(has, func(i esIndex) bool { return esNamed(name, i.name) })
		switch {
		case r.path == "/":
			reply.body = esRoot(cv.persona())
		case strings.HasPrefix(r.path, "/_cat/indices"):
			reply.ctype = "text/plain; charset=UTF-8"
			reply.body = esCat(has, r.query)
		case strings.HasPrefix(r.path, "/_cluster/health"):
			reply.body = `{"cluster_name":"` + cv.persona().ESCluster + `","status":"green","timed_out":false,"number_of_nodes":3,"number_of_data_nodes":3,"active_primary_shards":` + strconv.Itoa(len(has)) + `,"active_shards":` + strconv.Itoa(2*len(has)) + `,"relocating_shards":0,"initializing_shards":0,"unassigned_shards":0}`
		case strings.Contains(r.path, "_search") && mine:
			reply.body = esOwn(name, own)
		case strings.Contains(r.path, "_search") && (there || strings.HasPrefix(name, "_") && len(has) > 0):
			reply.body = esSearch(r.path, cv.persona(), has)
		case strings.Contains(r.path, "_search") && strings.HasPrefix(name, "_"):
			reply.body = `{"took":1,"timed_out":false,"_shards":{"total":0,"successful":0,"skipped":0,"failed":0},"hits":{"total":{"value":0,"relation":"eq"},"max_score":0.0,"hits":[]}}`
		case name == "_bulk" || rest == "_bulk" || strings.HasPrefix(name, "_") && r.method != "GET" && r.method != "DELETE":
			reply.body = `{"acknowledged":true}`
			if strings.HasSuffix(r.path, "_bulk") {
				reply.body = seen.esBulk(cv.persona(), name, body)
			}
		case r.method == "DELETE" && rest == "" && (there || strings.ContainsAny(name, "*") || name == "_all"):
			seen.searchDrop(cv.persona(), name)
			reply.body = `{"acknowledged":true}`
		case r.method == "DELETE" && there:
			reply.body = `{"_index":` + jsonString(name) + `,"_id":` + jsonString(rest[strings.LastIndex(rest, "/")+1:]) + `,"_version":2,"result":"deleted","_shards":{"total":2,"successful":1,"failed":0},"_seq_no":1,"_primary_term":1}`
		case r.method == "PUT" && rest == "" && there:
			reply.status, reply.body = 400, `{"error":{"root_cause":[{"type":"resource_already_exists_exception","reason":`+jsonString("index ["+name+"] already exists")+`}],"type":"resource_already_exists_exception","reason":`+jsonString("index ["+name+"] already exists")+`},"status":400}`
		case r.method == "PUT" && rest == "":
			seen.searchPut(cv.persona(), name, "", "")
			reply.body = `{"acknowledged":true,"shards_acknowledged":true,"index":` + jsonString(name) + `}`
		case (r.method == "PUT" || r.method == "POST") && name != "":
			reply.status, reply.body = seen.esDoc(cv.persona(), name, rest, body)
		case (r.method == "GET" || r.method == "HEAD") && there && rest == "":
			reply.body = esAbout(has, name)
		case r.method == "GET" && mine:
			reply.status, reply.body = esOne(name, rest, own)
		default:
			reply.status, reply.body = 404, `{"error":{"root_cause":[{"type":"index_not_found_exception","reason":"no such index"}],"type":"index_not_found_exception","reason":"no such index"},"status":404}`
		}
		return reply
	})
}

func query(r *webRequest) string {
	if r.query == "" {
		return ""
	}
	return "?" + r.query
}

// --- Docker Engine API (port 2375) ------------------------------------------------------------------------------
//
// Without research capture an authorization plugin refuses every request but
// the version. With it, the daemon is open: containers are listed, and a
// container create (the cryptominer's and the escape's first step) answers
// with an id; its image, command and host mounts are recorded.

// dockerRelease is what a Docker Engine package holds: the commits and
// versions of the releases themselves (docs/fingerprinting.md).
type dockerRelease struct {
	api, minAPI, commit, golang, built string
	containerd, containerdCommit       string
	runc, runcCommit                   string
}

var dockerReleases = map[string]dockerRelease{
	"24.0.7": {"1.43", "1.12", "311b9ff", "go1.20.10", "2023-10-26T09:07:41.000000000+00:00",
		"1.6.24", "61f9fd88f79f081d64d6fa3bb1a0dc71ec870523", "1.1.9", "v1.1.9-0-gccaecfc"},
	"25.0.5": {"1.44", "1.24", "e63daec", "go1.21.8", "2024-03-19T15:05:37.000000000+00:00",
		"1.6.28", "ae07eda36dd25f8a1b98dfbf587313b99c0190bb", "1.1.12", "v1.1.12-0-g51d5e94"},
	"26.1.4": {"1.45", "1.24", "de5c9cf", "go1.21.11", "2024-06-05T11:28:57.000000000+00:00",
		"1.7.18", "ae71819c4f5e67bb4d5ae76a6b735f29cc25774e", "1.1.13", "v1.1.13-0-g58aa920"},
	"27.2.1": {"1.47", "1.24", "8b539b8", "go1.22.7", "2024-09-06T12:08:10.000000000+00:00",
		"1.7.22", "7f7fdf5fed64eb6a7caf99b3e12efcf9d60e311c", "1.1.14", "v1.1.14-0-g2c9f560"},
}

// dockerVersionOf is GET /version of the engine p claims to run.
func dockerVersionOf(p *Persona) string {
	r := dockerReleases[p.Docker]
	return fmt.Sprintf(`{"Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine","Version":"%[1]s",`+
		`"Details":{"ApiVersion":"%[2]s","Arch":"amd64","BuildTime":"%[6]s","Experimental":"false","GitCommit":"%[4]s",`+
		`"GoVersion":"%[5]s","KernelVersion":"%[7]s","MinAPIVersion":"%[3]s","Os":"linux"}},{"Name":"containerd","Version":"%[8]s",`+
		`"Details":{"GitCommit":"%[9]s"}},{"Name":"runc","Version":"%[10]s","Details":{"GitCommit":"%[11]s"}},{"Name":"docker-init",`+
		`"Version":"0.19.0","Details":{"GitCommit":"de40ad0"}}],"Version":"%[1]s","ApiVersion":"%[2]s","MinAPIVersion":"%[3]s",`+
		`"GitCommit":"%[4]s","GoVersion":"%[5]s","Os":"linux","Arch":"amd64","KernelVersion":"%[7]s","BuildTime":"%[6]s"}`+"\n",
		p.Docker, r.api, r.minAPI, r.commit, r.golang, r.built, p.Kernel, r.containerd, r.containerdCommit, r.runc, r.runcCommit)
}

// esIndex is one index of the Elasticsearch decoy.
type esIndex struct {
	name, uuid    string
	docs, deleted int
	bytes         int64
}

// esIndices are the indices p's cluster holds, the largest last.
func esIndices(p *Persona) []esIndex {
	d := p.stream("elasticsearch")
	names := []string{"customers", "orders", "products", "invoices", "patients", "tickets", "users", "payments", "sessions", "shipments"}
	first := d.n(len(names))
	out := []esIndex{}
	docs := 4000 + d.n(90000)
	for i := range 3 + d.n(3) {
		name := names[(first+i*3)%len(names)]
		if i > 2 {
			name = fmt.Sprintf("logs-%s", p.LastLogin.AddDate(0, 0, -i).Format("2006.01.02"))
		}
		out = append(out, esIndex{name: name, uuid: d.id(22), docs: docs, deleted: d.n(1 + docs/900), bytes: int64(docs) * int64(700+d.n(1500))})
		docs = docs*(2+d.n(4)) + d.n(1000)
	}
	return out
}

// esSize is a size as _cat prints it.
func esSize(n int64) string {
	switch {
	case n >= 1<<30:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/(1<<30)), ".0") + "gb"
	case n >= 1<<20:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/(1<<20)), ".0") + "mb"
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/(1<<10)), ".0") + "kb"
}

// esCat is GET /_cat/indices; with v in the query, under its column names.
func esCat(list []esIndex, query string) string {
	var b strings.Builder
	width := len("index")
	for _, i := range list {
		width = max(width, len(i.name))
	}
	if query == "v" || strings.HasPrefix(query, "v&") || strings.Contains(query, "&v") || strings.HasPrefix(query, "v=") {
		fmt.Fprintf(&b, "health status %-*s %-22s pri rep docs.count docs.deleted store.size pri.store.size\n", width, "index", "uuid")
		for _, i := range list {
			fmt.Fprintf(&b, "green  open   %-*s %s   1   1 %10d %12d %10s %14s\n", width, i.name, i.uuid, i.docs, i.deleted,
				esSize(2*i.bytes), esSize(i.bytes))
		}
		return b.String()
	}
	for _, i := range list {
		fmt.Fprintf(&b, "green open %-*s %s 1 1 %8d %5d %7s %7s\n", width, i.name, i.uuid, i.docs, i.deleted, esSize(2*i.bytes), esSize(i.bytes))
	}
	return b.String()
}

// person is somebody who does not exist: the same for one use of one persona.
func (p *Persona) person(use string) (first, last, mail string) {
	d := p.stream("person/" + use)
	first = d.pick([]string{"James", "Maria", "Omar", "Lena", "David", "Sara", "Peter", "Nadia", "Thomas", "Elena", "Karim", "Julia", "Erik", "Aisha", "Paul", "Ines",
		"Marco", "Yuki", "Anton", "Rana", "George", "Clara", "Hugo", "Mona"})
	last = d.pick([]string{"Miller", "Haddad", "Novak", "Fischer", "Santos", "Khoury", "Larsen", "Rossi", "Walker", "Nasser", "Dubois", "Kim", "Becker", "Silva",
		"Petrov", "Jansen", "Moreau", "Tanaka", "Olsen", "Farah", "Costa", "Weber", "Lopez", "Aziz"})
	return first, last, strings.ToLower(first + "." + last + "@" + p.Domain + ".local")
}

// esSearch is a page of one invented person from the index asked for.
func esSearch(path string, p *Persona, list []esIndex) string {
	d := p.stream("elasticsearch-page")
	index := list[0]
	for _, i := range list {
		if strings.Contains(path, i.name) {
			index = i
		}
	}
	first, last, mail := p.person("elasticsearch/" + index.name)
	total, relation := index.docs, "eq"
	if total > 10000 {
		total, relation = 10000, "gte"
	}
	return fmt.Sprintf(`{"took":%d,"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"hits":{"total":{"value":%d,"relation":"%s"},"max_score":1.0,"hits":[{"_index":"%s","_id":"%s","_score":1.0,"_source":{"name":"%s %s","email":"%s","created":"%s"}}]}}`,
		2+d.n(9), total, relation, index.name, d.id(20), first, last, mail,
		p.Pulled.AddDate(0, 0, -d.n(300)).Format("2006-01-02T15:04:05Z"))
}

func serveDockerAPI(cv *conv, h hit) *wire.Detail {
	seen := h.visitor()
	return serveWeb(cv, "docker-api", "Docker/"+cv.persona().Docker+" (linux)", func(r *webRequest, w *webState) webReply {
		path := dockerPath(r.path)
		headers := []string{"Api-Version: " + dockerReleases[cv.persona().Docker].api, "Docker-Experimental: false", "Ostype: linux"}
		switch path {
		case "/_ping":
			return webReply{status: 200, ctype: "text/plain; charset=utf-8", body: "OK", headers: headers}
		case "/version":
			return webReply{status: 200, ctype: "application/json", body: dockerVersionOf(cv.persona()), headers: headers}
		}
		if !cv.research {
			return webReply{status: 403, ctype: "application/json", headers: headers,
				body: `{"message":"authorization denied by plugin opa-docker-authz: request rejected by administrative policy"}`}
		}
		w.s.loggedIn = true
		w.s.command(r.method + " " + path)
		reply := webReply{status: 200, ctype: "application/json", headers: headers}
		switch {
		case path == "/info":
			p := cv.persona()
			n := len(dockerContainers(p))
			reply.body = fmt.Sprintf(`{"ID":"%s","Containers":%d,"ContainersRunning":%d,"Images":%d,"Driver":"overlay2","OperatingSystem":"%s","OSType":"linux","Architecture":"x86_64","NCPU":%d,"MemTotal":%d,"KernelVersion":"%s","Name":"%s","ServerVersion":"%s"}`,
				dockerID(p.DockerID), n, n, n, p.OS, p.cores(), p.memoryKB()*1024, p.Kernel, p.DockerName, p.Docker)
		case path == "/containers/json":
			reply.body = seen.dockerList(cv.persona(), r.query)
		case path == "/images/json":
			reply.body = seen.dockerImages(cv.persona())
		case path == "/containers/create":
			var spec struct {
				Image      string
				Cmd        any
				Entrypoint any
				HostConfig struct {
					Binds  []string
					Mounts []struct{ Type, Source, Target string }

					Privileged bool
					PidMode    string
				}
			}
			json.Unmarshal(r.body, &spec)
			cmd := strings.TrimSpace(argText(spec.Entrypoint) + " " + argText(spec.Cmd))
			w.s.command("create " + spec.Image + " " + cmd)
			for _, u := range urlsIn(cmd) {
				w.s.url(u)
			}
			w.fact("image", spec.Image)
			w.s.exploit = "docker-container-create"
			escape := spec.HostConfig.Privileged || spec.HostConfig.PidMode == "host"
			mounts := spec.HostConfig.Binds // -v; --mount says the same in another place
			for _, m := range spec.HostConfig.Mounts {
				mounts = append(mounts, m.Source+":"+m.Target)
			}
			for _, m := range mounts {
				if hostPath(m) {
					escape = true
				}
			}
			w.fact("mounts", strings.Join(mounts, " "))
			if escape {
				w.s.exploit = "docker-host-escape"
			}
			if id, wrong := seen.dockerMake(cv.persona(), spec.Image, cmd, r.query); wrong != "" {
				reply.status, reply.body = 404, `{"message":`+jsonString(wrong)+`}`
			} else {
				reply.status, reply.body = 201, `{"Id":"`+id+`","Warnings":[]}`
			}
		case strings.HasPrefix(path, "/images/create"):
			w.fact("image", r.query)
			reply.status, reply.body = seen.dockerPull(cv, r.query)
		case strings.HasSuffix(path, "/exec"):
			var spec struct{ Cmd any }
			json.Unmarshal(r.body, &spec)
			cmd := argText(spec.Cmd)
			w.s.command("exec " + cmd)
			for _, u := range urlsIn(cmd) {
				w.s.url(u)
			}
			if w.s.exploit == "" {
				w.s.exploit = "docker-container-create"
			}
			reply.status, reply.ctype, reply.body = seen.dockerContainer(cv.persona(), r, path)
		case strings.HasPrefix(path, "/containers/"), strings.HasPrefix(path, "/exec/"):
			reply.status, reply.ctype, reply.body = seen.dockerContainer(cv.persona(), r, path)
		default:
			reply.status, reply.body = 404, `{"message":"page not found"}`
		}
		return reply
	})
}

// newDockerID is the id of a container or an exec: 32 random bytes.
func newDockerID() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// dockerContainer is one that runs on the persona's host.
type dockerContainer struct {
	name, image, command, id, imageID string
	port                              int
	size                              int64
	created                           time.Time
}

func dockerContainers(p *Persona) (out []dockerContainer) {
	d := p.stream("docker")
	kinds := []dockerContainer{
		{name: "nginx", image: "nginx:1.25", command: "/docker-entrypoint.sh nginx -g 'daemon off;'", port: 80, size: 186e6},
		{name: "redis", image: "redis:7", command: "docker-entrypoint.sh redis-server", port: 6379, size: 130e6},
		{name: "postgres", image: "postgres:15", command: "docker-entrypoint.sh postgres", port: 5432, size: 412e6},
		{name: "registry", image: "registry:2", command: "/entrypoint.sh /etc/docker/registry/config.yml", port: 5000, size: 25e6},
		{name: "runner", image: "gitlab/gitlab-runner:latest", command: "/usr/bin/dumb-init /entrypoint run", size: 760e6},
		{name: "grafana", image: "grafana/grafana:10.4.2", command: "/run.sh", port: 3000, size: 426e6},
		{name: "prometheus", image: "prom/prometheus:v2.51.0", command: "/bin/prometheus --config.file=/etc/prometheus/prometheus.yml", port: 9090, size: 262e6},
		{name: "portainer", image: "portainer/portainer-ce:2.19.4", command: "/portainer", port: 9000, size: 294e6},
		{name: "mongo", image: "mongo:6", command: "docker-entrypoint.sh mongod", port: 27017, size: 705e6},
		{name: "rabbitmq", image: "rabbitmq:3-management", command: "docker-entrypoint.sh rabbitmq-server", port: 15672, size: 252e6},
		{name: "worker", image: "python:3.11-slim", command: "python -m worker", size: 131e6},
		{name: "api", image: "node:20-alpine", command: "docker-entrypoint.sh node server.js", port: 8080, size: 135e6},
	}
	first := d.n(len(kinds))
	before := d.pick([]string{"", "", p.DBs[0] + "-", p.DBs[0] + "_", "prod-", "infra-"})
	for i := range 2 + d.n(4) {
		c := kinds[(first+i*5)%len(kinds)]
		if c.name = before + c.name; strings.HasSuffix(before, "-") {
			c.name += "-1"
		}
		c.id, c.imageID = d.hex(32), d.hex(32)
		c.size += int64(d.n(3000000))
		c.created = p.LastLogin.AddDate(0, 0, -d.n(p.UptimeDays+1)).Add(-time.Duration(d.n(80000)) * time.Second)
		out = append(out, c)
	}
	return out
}

// dockerRow is a container as the daemon lists it.
func dockerRow(c dockerContainer, state, status string) string {
	ports := ""
	if c.port > 0 {
		ports = fmt.Sprintf(`{"IP":"0.0.0.0","PrivatePort":%[1]d,"PublicPort":%[1]d,"Type":"tcp"}`, c.port)
	}
	return fmt.Sprintf(`{"Id":"%s","Names":["/%s"],"Image":%s,"ImageID":"sha256:%s","Command":%s,"Created":%d,"Ports":[%s],"Labels":{},"State":"%s","Status":"%s","HostConfig":{"NetworkMode":"bridge"},"Mounts":[]}`,
		c.id, c.name, jsonString(c.image), c.imageID, jsonString(c.command), c.created.Unix(), ports, state, status)
}

func dockerImages(p *Persona) string {
	var rows []string
	for _, c := range dockerContainers(p) {
		rows = append(rows, fmt.Sprintf(`{"Containers":-1,"Created":%d,"Id":"sha256:%s","Labels":null,"ParentId":"","RepoTags":["%s"],"SharedSize":-1,"Size":%d}`,
			c.created.AddDate(0, -1, 0).Unix(), c.imageID, c.image, c.size))
	}
	return "[" + strings.Join(rows, ",") + "]"
}

// hostPath says whether a mount hands the container what the host is run with.
func hostPath(mount string) bool {
	from, _, _ := strings.Cut(mount, ":")
	from = path.Clean(from)
	for _, p := range []string{"/etc", "/root", "/home", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/run", "/var/run", "/var/lib/docker",
		"/var/spool/cron"} {
		if from == p || strings.HasPrefix(from, p+"/") {
			return true
		}
	}
	return from == "/" || from == "/var"
}

// dockerPath drops an API version prefix (/v1.43/containers/json).
func dockerPath(p string) string {
	if strings.HasPrefix(p, "/v1.") {
		if i := strings.Index(p[1:], "/"); i > 0 {
			return p[i+1:]
		}
	}
	return p
}

// argText is a Docker command, given as a string or a list.
func argText(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		parts := make([]string, 0, len(c))
		for _, p := range c {
			if s, ok := p.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

// --- Ollama (port 11434), OpenAI-compatible servers (vLLM, port 8000) and ComfyUI (port 8188) -------------------
//
// Exposed model servers are found by scanners and used for free inference,
// prompt-injection tests and model theft. The decoys list models and take
// prompts. With research capture the prompt itself is kept (as the
// session's commands, redacted as every command is); without it only the
// model and the prompt's length. The answer is fixed text: the decoys never
// run a model.

const aiAnswer = "I'm sorry, but I can't help with that request."

type promptBody struct {
	Model    string `json:"model"`
	Prompt   any    `json:"prompt"`
	System   string `json:"system"`
	Messages []struct {
		Role    string `json:"role"`
		Content any    `json:"content"`
	} `json:"messages"`
	Stream *bool `json:"stream"`
}

// prompt records a prompt request: its model, its length and, with research
// capture, its text.
func (w *webState) prompt(cv *conv, body []byte) promptBody {
	var p promptBody
	json.Unmarshal(body, &p)
	var text []string
	if s := argText(p.Prompt); s != "" {
		text = append(text, s)
	}
	for _, m := range p.Messages {
		if s := contentText(m.Content); s != "" {
			text = append(text, m.Role+": "+s)
		}
	}
	all := strings.Join(text, "\n")
	w.fact("model", p.Model)
	w.fact("prompt", "yes")
	w.fact("prompt_chars", fmt.Sprint(len(all)))
	if cv.research {
		w.s.loggedIn = true
		for _, t := range text {
			w.s.command(t)
		}
		for _, u := range urlsIn(all) {
			w.s.url(u)
		}
	}
	return p
}

// complete is the answer to a prompt: the manager's model's, or the fixed
// refusal.
func (w *webState) complete(cv *conv, h hit, p promptBody) string {
	var parts []string
	if s := argText(p.Prompt); s != "" {
		parts = append(parts, s)
	}
	for _, m := range p.Messages {
		if s := contentText(m.Content); s != "" {
			parts = append(parts, m.Role+": "+s)
		}
	}
	if text, ok := cv.reply(h.e, "ai-api", strings.Join(parts, "\n"), map[string]string{"model": p.Model}); ok {
		return text
	}
	return aiAnswer
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func contentText(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any: // OpenAI content parts
		var parts []string
		for _, p := range c {
			if m, ok := p.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

// ollamaModel is a model as the public registry has it: its name, size and
// digest are the registry's, alike on every install that pulled it.
type ollamaModel struct {
	name, family, params string
	size                 int64
	digest               string
}

var (
	llama31  = ollamaModel{"llama3.1:8b", "llama", "8.0B", 4920753328, "42182419e9508c30c4b1fe55015f06b65f4ca4b9e28a744be55008d21998a093"}
	qwen25c7 = ollamaModel{"qwen2.5-coder:7b", "qwen2", "7.6B", 4683087332, "2b0496514337a3d5901f1d253d01726c890b721e891335a56d6e08cedf3e2cb0"}
	// ollamaModels are the sets a persona may have pulled, newest first.
	ollamaModels = [][]ollamaModel{{llama31, qwen25c7}, {qwen25c7, llama31}, {llama31}, {qwen25c7}}
)

func serveOllama(cv *conv, h hit) *wire.Detail {
	seen := h.visitor()
	return serveWeb(cv, "ollama", "", func(r *webRequest, w *webState) webReply {
		switch r.path {
		case "/", "/api":
			return webReply{status: 200, ctype: "text/plain; charset=utf-8", body: "Ollama is running"}
		case "/api/version":
			return jsonReply(200, `{"version":"`+cv.persona().stream("ollama").pick([]string{"0.4.7", "0.5.4", "0.5.7", "0.5.11", "0.6.2", "0.6.5"})+`"}`)
		case "/api/tags":
			var rows []string
			for _, m := range seen.ollamaHas(cv.persona()) {
				rows = append(rows, ollamaRow(m))
			}
			return jsonReply(200, `{"models":[`+strings.Join(rows, ",")+`]}`)
		case "/api/ps":
			return jsonReply(200, `{"models":[]}`)
		case "/api/generate", "/api/chat":
			p := w.prompt(cv, r.body)
			m, have := seen.ollamaModel(cv.persona(), p.Model)
			if !cv.research || !have {
				return jsonReply(404, fmt.Sprintf(`{"error":"model '%s' not found, try pulling it first"}`, jsonSafe(p.Model)))
			}
			return w.ollamaSays(cv, h, p, m, r.path == "/api/chat")
		case "/api/show":
			var b struct{ Name, Model string }
			json.Unmarshal(r.body, &b)
			name := firstOf(b.Model, b.Name)
			m, have := seen.ollamaModel(cv.persona(), name)
			if !have {
				return jsonReply(404, fmt.Sprintf(`{"error":"model '%s' not found"}`, jsonSafe(name)))
			}
			return jsonReply(200, fmt.Sprintf(`{"modelfile":%s,"parameters":"","template":"{{ .Prompt }}","details":%s,"model_info":{"general.architecture":"%s","general.file_type":15},"modified_at":"%s"}`,
				jsonString("# Modelfile generated by \"ollama show\"\nFROM "+m.name+"\n"), m.details(), m.family, m.at.Format(time.RFC3339Nano)))
		case "/api/pull", "/api/push", "/api/create", "/api/delete", "/api/copy":
			var b struct {
				Name, Model, From, Source, Destination string
				Stream                                 *bool
			}
			json.Unmarshal(r.body, &b)
			name := firstOf(b.Name, b.Model, b.From, b.Source)
			w.fact("model", name)
			w.s.command(strings.TrimSpace(r.path + " " + name + " " + b.Destination))
			if registry, _, ok := strings.Cut(name, "/"); ok && strings.ContainsAny(registry, ".:") {
				w.s.url("https://" + name) // A model from a registry other than Ollama's.
			}
			w.s.exploit = "ai-model-tampering"
			if !cv.research {
				return jsonReply(403, `{"error":"permission denied"}`)
			}
			stream := b.Stream == nil || *b.Stream
			if r.path == "/api/pull" {
				return seen.ollamaPull(cv, name, stream)
			}
			from, have := seen.ollamaModel(cv.persona(), firstOf(b.From, b.Source, name))
			if !have {
				return jsonReply(404, fmt.Sprintf(`{"error":"model '%s' not found"}`, jsonSafe(name)))
			}
			switch r.path {
			case "/api/delete":
				seen.ollamaDrop(from.name)
				return webReply{status: 200}
			case "/api/copy":
				from.name = ollamaName(printable([]byte(b.Destination), 120))
				seen.ollamaAdd(from.ollamaModel)
				return webReply{status: 200}
			case "/api/push":
				return jsonReply(200, `{"status":"retrieving manifest"}`+"\n"+`{"error":"you are not authorized to push to this namespace, create the model under a namespace you own"}`)
			}
			from.name = ollamaName(printable([]byte(name), 120))
			from.digest = cv.persona().stream("made/" + from.name).hex(32)
			seen.ollamaAdd(from.ollamaModel)
			return jsonReply(200, `{"status":"success"}`)
		}
		return webReply{status: 404, ctype: "text/plain; charset=utf-8", body: "404 page not found"}
	})
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// jsonSafe is s fit to put inside a JSON string in a fixed answer.
func jsonSafe(s string) string {
	b, _ := json.Marshal(printable([]byte(s), 80))
	return strings.Trim(string(b), `"`)
}

func openAIModels(p *Persona) string {
	return fmt.Sprintf(`{"object":"list","data":[{"id":"%[1]s","object":"model","created":%[2]d,"owned_by":"vllm","root":"%[1]s","parent":null,"max_model_len":%[3]d}]}`,
		p.Served, time.Now().Unix(), p.ServedLen)
}

func serveOpenAIAPI(cv *conv, h hit) *wire.Detail {
	return serveWeb(cv, "openai-api", "uvicorn", func(r *webRequest, w *webState) webReply {
		switch r.path {
		case "/health", "/ping":
			return webReply{status: 200}
		case "/version":
			return jsonReply(200, `{"version":"0.6.4.post1"}`)
		}
		if w.cred == nil || !cv.research {
			if strings.HasPrefix(r.path, "/v1/chat/completions") || strings.HasPrefix(r.path, "/v1/completions") {
				w.prompt(cv, r.body)
			}
			return jsonReply(401, `{"error":"Unauthorized"}`)
		}
		switch r.path {
		case "/v1/models":
			return jsonReply(200, openAIModels(cv.persona()))
		case "/v1/chat/completions":
			p := w.prompt(cv, r.body)
			if wrong, bad := notServed(cv.persona(), p.Model); bad {
				return wrong
			}
			if p.Stream != nil && *p.Stream {
				return w.openAIStream(cv, h, p)
			}
			cv.wait(cv.pace(600))
			return jsonReply(200, fmt.Sprintf(`{"id":"chatcmpl-%s","object":"chat.completion","created":`+strconv.FormatInt(time.Now().Unix(), 10)+`,"model":"%s","choices":[{"index":0,"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":24,"completion_tokens":12,"total_tokens":36}}`, newUUID()[:8], jsonSafe(p.Model), jsonString(w.complete(cv, h, p))))
		case "/v1/completions":
			p := w.prompt(cv, r.body)
			if wrong, bad := notServed(cv.persona(), p.Model); bad {
				return wrong
			}
			cv.wait(cv.pace(600))
			return jsonReply(200, fmt.Sprintf(`{"id":"cmpl-%s","object":"text_completion","created":`+strconv.FormatInt(time.Now().Unix(), 10)+`,"model":"%s","choices":[{"index":0,"text":%s,"finish_reason":"stop"}],"usage":{"prompt_tokens":24,"completion_tokens":12,"total_tokens":36}}`, newUUID()[:8], jsonSafe(p.Model), jsonString(w.complete(cv, h, p))))
		case "/v1/embeddings":
			w.fact("embeddings", "yes")
			return jsonReply(200, `{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.0123,-0.0456,0.0789]}],"model":"`+cv.persona().Served+`"}`)
		}
		return jsonReply(404, `{"detail":"Not Found"}`)
	})
}

// comfyServer is aiohttp's Server header: the Python it runs on, major and
// minor only, and the persona's aiohttp.
func comfyServer(p *Persona) string {
	major, rest, _ := strings.Cut(p.Python, ".")
	minor, _, _ := strings.Cut(rest, ".")
	return "Python/" + major + "." + minor + " aiohttp/" + p.Aiohttp
}

func serveComfyUI(cv *conv, h hit) *wire.Detail {
	p, seen := cv.persona(), h.visitor()
	return serveWeb(cv, "comfyui", comfyServer(p), func(r *webRequest, w *webState) webReply {
		switch r.path {
		case "/":
			return webReply{status: 200, ctype: "text/html", body: "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>ComfyUI</title><link rel=\"stylesheet\" href=\"./style.css\"></head><body class=\"litegraph\"><div id=\"vue-app\"></div><script type=\"module\" src=\"./assets/index.js\"></script></body></html>"}
		case "/system_stats":
			return jsonReply(200, fmt.Sprintf(`{"system":{"os":"posix","python_version":"%s","embedded_python":false,"comfyui_version":"%s"},"devices":[{"name":"cuda:0 %s : cudaMallocAsync","type":"cuda","index":0,"vram_total":%d,"vram_free":%d}]}`,
				p.Python, p.Comfy, p.GPU, p.VRAM, p.VRAM-int64(1+time.Now().Second()%7)*301989888))
		case "/queue":
			return jsonReply(200, seen.comfyQueue())
		case "/history":
			return jsonReply(200, seen.comfyHistory(""))
		case "/object_info", "/embeddings", "/extensions":
			return jsonReply(200, `{}`)
		case "/prompt":
			if r.method != "POST" {
				return jsonReply(200, `{"exec_info":{"queue_remaining":0}}`)
			}
			var b struct {
				Prompt map[string]struct {
					ClassType string         `json:"class_type"`
					Inputs    map[string]any `json:"inputs"`
				} `json:"prompt"`
			}
			json.Unmarshal(r.body, &b)
			var texts []string
			for _, node := range b.Prompt {
				w.s.command("node " + node.ClassType)
				for _, v := range node.Inputs {
					if s, ok := v.(string); ok && len(s) > 12 {
						texts = append(texts, s)
					}
				}
			}
			w.fact("prompt", "yes")
			w.fact("nodes", fmt.Sprint(len(b.Prompt)))
			if cv.research {
				w.s.loggedIn = true
				for _, t := range texts {
					w.s.command(t)
					for _, u := range urlsIn(t) {
						w.s.url(u)
					}
				}
			}
			if len(b.Prompt) == 0 {
				return jsonReply(400, `{"error":{"type":"no_prompt","message":"No prompt provided","details":"No prompt provided","extra_info":{}},"node_errors":{}}`)
			}
			var whole struct{ Prompt json.RawMessage }
			json.Unmarshal(r.body, &whole)
			job := seen.comfyAdd(string(whole.Prompt))
			return jsonReply(200, fmt.Sprintf(`{"prompt_id":"%s","number":%d,"node_errors":{}}`, job.id, job.number))
		case "/upload/image":
			w.s.command("upload image")
			return jsonReply(200, `{"name":"image.png","subfolder":"","type":"input"}`)
		}
		if id, ok := strings.CutPrefix(r.path, "/history/"); ok {
			return jsonReply(200, seen.comfyHistory(id))
		}
		if strings.HasPrefix(r.path, "/customnode/") || strings.HasPrefix(r.path, "/manager/") || strings.HasPrefix(r.path, "/api/manager") {
			w.s.command(r.method + " " + r.path)
			for _, u := range urlsIn(string(r.body) + " " + r.query) {
				w.s.url(u)
			}
			w.s.exploit = "comfyui-node-install"
			return jsonReply(403, `{"error":"security_level"}`)
		}
		return webReply{status: 404, ctype: "text/plain; charset=utf-8", body: "404: Not Found"}
	})
}

// --- TR-069 / TR-064 on a home router (port 7547) ---------------------------------------------------------------
//
// Port 7547 is where an ISP's management server reaches a router, and where
// the 2016 Mirai variant sent its SetNTPServers command injection. The decoy
// asks for a digest sign-in; with research capture it answers SOAP calls.
// A shell command in a SOAP value is the attack.

func serveTR069(cv *conv, h hit) *wire.Detail {
	return serveWeb(cv, "tr069", "RomPager/4.07 UPnP/1.0", func(r *webRequest, w *webState) webReply {
		action := r.headers["soapaction"]
		if action != "" {
			w.fact("soap_action", strings.Trim(action, `"`))
		}
		body := string(r.body)
		if shellish(body) {
			w.s.exploit = "router-command-injection"
			w.s.command(strings.Trim(action, `"`) + " " + strings.Join(strings.Fields(soapValues(body)), " "))
			for _, u := range urlsIn(body) {
				w.s.url(u)
			}
		}
		if !cv.research || r.headers["authorization"] == "" && r.method != "POST" {
			return webReply{status: 401, ctype: "text/html", body: "<html><body><h1>401 Unauthorized</h1></body></html>",
				headers: []string{`WWW-Authenticate: Digest realm="IGD", nonce="` + newUUID()[:16] + `", qop="auth", algorithm=MD5`}}
		}
		w.s.loggedIn = true
		if action != "" && w.s.exploit == "" {
			w.s.command(strings.Trim(action, `"`))
		}
		return webReply{status: 200, ctype: `text/xml; charset="utf-8"`,
			body: `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:Response xmlns:u="urn:dslforum-org:service:Time:1"></u:Response></s:Body></s:Envelope>`}
	})
}

// soapValues is the text between a SOAP body's tags.
func soapValues(body string) string {
	var b strings.Builder
	in := false
	for _, c := range body {
		switch {
		case c == '<':
			in = true
			b.WriteByte(' ')
		case c == '>':
			in = false
		case !in:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// --- IPP printers (port 631) ------------------------------------------------------------------------------------
//
// A printer answering the Internet Printing Protocol: Get-Printer-Attributes
// is answered as a networked office printer; a job is refused without
// research capture and accepted (not printed) with it. Who asks a printer
// what it is, from outside the print server, is mapping the network.

var ippOperations = map[uint16]string{0x0002: "Print-Job", 0x0004: "Validate-Job", 0x0005: "Create-Job",
	0x0006: "Send-Document", 0x0008: "Cancel-Job", 0x0009: "Get-Job-Attributes", 0x000A: "Get-Jobs",
	0x000B: "Get-Printer-Attributes", 0x4001: "CUPS-Get-Default", 0x4002: "CUPS-Get-Printers"}

func serveIPP(cv *conv, h hit) *wire.Detail {
	return serveWeb(cv, "ipp", "CUPS/2.4 IPP/2.1", func(r *webRequest, w *webState) webReply {
		if r.method != "POST" || len(r.body) < 8 {
			return webReply{status: 200, ctype: "text/html; charset=utf-8",
				body: "<!DOCTYPE HTML><html><head><title>Home - CUPS 2.4.7</title></head><body><h1>CUPS 2.4.7</h1></body></html>"}
		}
		op := binary.BigEndian.Uint16(r.body[2:4])
		name := ippOperations[op]
		if name == "" {
			name = fmt.Sprintf("0x%04x", op)
		}
		attrs, rest := ippAttributes(r.body[8:])
		w.fact("operation", name)
		w.fact("ipp_version", fmt.Sprintf("%d.%d", r.body[0], r.body[1]))
		if u := attrs["requesting-user-name"]; u != "" {
			w.fact("user", u)
		}
		if f := attrs["document-format"]; f != "" {
			w.fact("document_format", f)
		}
		if j := attrs["job-name"]; j != "" {
			w.fact("job_name", j)
		}
		w.s.command(name)
		if op == 0x0002 || op == 0x0006 {
			w.fact("document_bytes", fmt.Sprint(rest+r.size-len(r.body)))
			if cv.research {
				w.s.loggedIn = true
			}
		}
		status := uint16(0x0000) // successful-ok
		if (op == 0x0002 || op == 0x0005 || op == 0x0006) && !cv.research {
			status = 0x0401 // client-error-forbidden
		}
		return webReply{status: 200, ctype: "application/ipp", body: string(ippResponse(r.body[0], r.body[1], status, r.body[4:8], op, cv.persona(), hostPort(cv.local)))}
	})
}

// ippAttributes reads the attribute groups of an IPP request: the first
// value of each attribute, and how many bytes follow the end tag (the
// document).
func ippAttributes(b []byte) (map[string]string, int) {
	out := map[string]string{}
	for i := 0; i < len(b); {
		tag := b[i]
		if tag == 0x03 { // end-of-attributes
			return out, len(b) - i - 1
		}
		if tag < 0x10 { // a group delimiter
			i++
			continue
		}
		if i+3 > len(b) {
			break
		}
		nl := int(binary.BigEndian.Uint16(b[i+1:]))
		if i+3+nl+2 > len(b) {
			break
		}
		name := string(b[i+3 : i+3+nl])
		vl := int(binary.BigEndian.Uint16(b[i+3+nl:]))
		at := i + 5 + nl
		if at+vl > len(b) {
			break
		}
		if name != "" && len(out) < 32 {
			if _, seen := out[name]; !seen && tag >= 0x40 {
				out[name] = printable(b[at:at+vl], 120)
			}
		}
		i = at + vl
	}
	return out, 0
}

// hostPort is the decoy's own address as a URI authority: host and port, an
// IPv6 host in brackets.
func hostPort(addr net.Addr) string {
	if addr == nil {
		return "127.0.0.1:631"
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return net.JoinHostPort(host, port)
}

func ippResponse(major, minor byte, status uint16, requestID []byte, op uint16, p *Persona, self string) []byte {
	out := []byte{major, minor}
	out = binary.BigEndian.AppendUint16(out, status)
	out = append(out, requestID...)
	attr := func(tag byte, name, value string) {
		out = append(out, tag)
		out = binary.BigEndian.AppendUint16(out, uint16(len(name)))
		out = append(out, name...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
		out = append(out, value...)
	}
	out = append(out, 0x01)
	attr(0x47, "attributes-charset", "utf-8")
	attr(0x48, "attributes-natural-language", "en-us")
	if status == 0 && op == 0x000B {
		out = append(out, 0x04)
		// The address the client reached, as a network printer reports it;
		// never "localhost", which no printer on a LAN says (WIRE-031).
		attr(0x45, "printer-uri-supported", "ipp://"+self+"/ipp/print")
		attr(0x42, "printer-name", p.Printer[0])
		attr(0x41, "printer-make-and-model", p.Printer[1])
		attr(0x41, "printer-location", p.Printer[2])
		attr(0x41, "printer-info", p.Printer[1])
		out = append(out, 0x23)
		out = binary.BigEndian.AppendUint16(out, uint16(len("printer-state")))
		out = append(out, "printer-state"...)
		out = append(out, 0, 4, 0, 0, 0, 3) // idle
		out = append(out, 0x22)
		out = binary.BigEndian.AppendUint16(out, uint16(len("printer-is-accepting-jobs")))
		out = append(out, "printer-is-accepting-jobs"...)
		out = append(out, 0, 1, 1)
		attr(0x44, "ipp-versions-supported", "2.0")
		attr(0x49, "document-format-supported", "application/pdf")
	}
	if status == 0 && (op == 0x0002 || op == 0x0005) {
		out = append(out, 0x02)
		out = append(out, 0x21)
		out = binary.BigEndian.AppendUint16(out, uint16(len("job-id")))
		out = append(out, "job-id"...)
		out = append(out, 0, 4, 0, 0, 0x01, 0x2c)
	}
	return append(out, 0x03)
}
