package listener

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// What Elasticsearch answers about what a visitor wrote themselves.

func esHit(index string, row [2]string) string {
	return fmt.Sprintf(`{"_index":%s,"_id":%s,"_score":1.0,"_source":%s}`, jsonString(index), jsonString(row[0]), row[1])
}

func esOwn(index string, rows [][2]string) string {
	var hits []string
	for _, r := range rows[:min(len(rows), 10)] {
		hits = append(hits, esHit(index, r))
	}
	return fmt.Sprintf(`{"took":1,"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"hits":{"total":{"value":%d,"relation":"eq"},"max_score":1.0,"hits":[%s]}}`,
		len(rows), strings.Join(hits, ","))
}

func esOne(index, rest string, rows [][2]string) (int, string) {
	id := rest[strings.LastIndex(rest, "/")+1:]
	for _, r := range rows {
		if r[0] == id {
			return 200, fmt.Sprintf(`{"_index":%s,"_id":%s,"_version":1,"_seq_no":0,"_primary_term":1,"found":true,"_source":%s}`, jsonString(index), jsonString(id), r[1])
		}
	}
	return 404, fmt.Sprintf(`{"_index":%s,"_id":%s,"found":false}`, jsonString(index), jsonString(id))
}

// esDoc stores one document: PUT or POST /index/_doc/id.
func (v *visitor) esDoc(p *Persona, index, rest, body string) (int, string) {
	if !json.Valid([]byte(body)) || !strings.HasPrefix(strings.TrimSpace(body), "{") {
		return 400, `{"error":{"root_cause":[{"type":"mapper_parsing_exception","reason":"failed to parse"}],"type":"mapper_parsing_exception","reason":"failed to parse"},"status":400}`
	}
	_, id, _ := strings.Cut(rest, "/")
	if id == "" {
		id = p.stream(fmt.Sprint("es-id/", time.Now().UnixNano())).id(20)
	}
	id = printable([]byte(id), 120)
	before, _ := v.searchRows(index)
	status, result, version := 201, "created", 1
	if slices.ContainsFunc(before, func(r [2]string) bool { return r[0] == id }) {
		status, result, version = 200, "updated", 2
	}
	v.searchPut(p, index, id, strings.TrimSpace(body))
	return status, fmt.Sprintf(`{"_index":%s,"_id":%s,"_version":%d,"result":"%s","_shards":{"total":2,"successful":1,"failed":0},"_seq_no":%d,"_primary_term":1}`,
		jsonString(index), jsonString(id), version, result, len(before))
}

// esBulk stores the documents of a bulk request: a line that says where, then
// the document.
func (v *visitor) esBulk(p *Persona, index, body string) string {
	var items []string
	lines := strings.Split(body, "\n")
	for i := 0; i+1 < len(lines) && len(items) < 100; i++ {
		var head map[string]struct {
			Index string `json:"_index"`
			ID    string `json:"_id"`
		}
		if json.Unmarshal([]byte(lines[i]), &head) != nil {
			continue
		}
		for what, to := range head {
			if what != "index" && what != "create" {
				continue
			}
			if to.Index == "" {
				to.Index = index
			}
			i++
			status, said := v.esDoc(p, printable([]byte(to.Index), 120), "_doc/"+to.ID, lines[i])
			if status < 300 {
				said = strings.TrimSuffix(said, "}") + fmt.Sprintf(`,"status":%d}`, status)
			}
			items = append(items, `{"`+what+`":`+said+`}`)
			break
		}
	}
	return `{"took":4,"errors":false,"items":[` + strings.Join(items, ",") + `]}`
}

// esAbout is GET /index: what the index is made of.
func esAbout(has []esIndex, name string) string {
	var rows []string
	for _, i := range has {
		if esNamed(name, i.name) {
			rows = append(rows, fmt.Sprintf(`%s:{"aliases":{},"mappings":{},"settings":{"index":{"routing":{"allocation":{"include":{"_tier_preference":"data_content"}}},"number_of_shards":"1","provided_name":%[1]s,"uuid":"%s","number_of_replicas":"1"}}}`,
				jsonString(i.name), i.uuid))
		}
	}
	return "{" + strings.Join(rows, ",") + "}"
}
