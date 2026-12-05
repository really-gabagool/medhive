// FHIR R4 REST side: presents as a HAPI FHIR JPA server.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- helpers ----------

func randID(n int) string {
	const a = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = a[int(b[i])%len(a)]
	}
	return string(b)
}

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

type ctxKey int

const connKey ctxKey = 0

var connSeq uint64

// limitListener caps concurrent connections.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

type limitConn struct {
	net.Conn
	once sync.Once
	sem  chan struct{}
}

func (c *limitConn) Close() error {
	c.once.Do(func() { <-c.sem })
	return c.Conn.Close()
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitConn{Conn: c, sem: l.sem}, nil
		default:
			c.Close()
		}
	}
}

// ---------- response plumbing ----------

type recorder struct {
	http.ResponseWriter
	status int
	n      int
}

func (r *recorder) WriteHeader(c int) { r.status = c; r.ResponseWriter.WriteHeader(c) }
func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	n, err := r.ResponseWriter.Write(b)
	r.n += n
	return n, err
}

type reqCtx struct {
	w           *recorder
	r           *http.Request
	body        []byte
	xml, pretty bool
	base        string // absolute base URL
	q           url.Values
	interaction string
	rtype       string
}

func (c *reqCtx) headers() {
	h := c.w.Header()
	h.Set("X-Powered-By", "HAPI FHIR "+*hapiVersion+" REST Server (FHIR Server; FHIR 4.0.1/R4)")
	h.Set("X-Request-ID", randID(16))
}

func (c *reqCtx) send(status int, res obj) {
	c.headers()
	var body []byte
	if c.xml {
		c.w.Header().Set("Content-Type", "application/fhir+xml;charset=utf-8")
		body = toFHIRXML(res, c.pretty)
	} else {
		c.w.Header().Set("Content-Type", "application/fhir+json;charset=utf-8")
		body = marshal(res)
		if c.pretty {
			body = indentJSON(body)
		}
	}
	c.w.WriteHeader(status)
	if c.r.Method != http.MethodHead {
		c.w.Write(body)
	}
}

func indentJSON(b []byte) []byte {
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return b
	}
	return out.Bytes()
}

func htmlEsc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

func (c *reqCtx) outcome(status int, severity, code, diag string) {
	sevTitle := strings.ToUpper(severity)
	div := `<div xmlns="http://www.w3.org/1999/xhtml"><h1>Operation Outcome</h1><table border="0"><tr><td style="font-weight: bold;">` +
		sevTitle + `</td><td>[]</td><td>` + htmlEsc(diag) + `</td></tr></table></div>`
	oo := obj{
		{"resourceType", "OperationOutcome"},
		{"text", obj{{"status", "generated"}, {"div", div}}},
		{"issue", []any{obj{{"severity", severity}, {"code", code}, {"diagnostics", diag}}}},
	}
	c.send(status, oo)
}

// Spring Boot's default error body, used for paths outside the FHIR base.
func springError(w *recorder, status int, path string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(obj{
		{"timestamp", time.Now().UTC().Format("2006-01-02T15:04:05.000+00:00")},
		{"status", status}, {"error", http.StatusText(status)}, {"path", path}})
	w.Write(b)
}

// ---------- server ----------

type fhirServer struct {
	st  *store
	log *jlog
}

func (s *fhirServer) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w := &recorder{ResponseWriter: rw}
	body, _ := io.ReadAll(io.LimitReader(r.Body, *maxBody+1))
	tooBig := int64(len(body)) > *maxBody

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	c := &reqCtx{w: w, r: r, body: body, q: r.URL.Query(), pretty: *prettyDef,
		base: scheme + "://" + r.Host + *basePath}
	c.xml = wantsXML(r, c.q)
	if p := c.q.Get("_pretty"); p != "" {
		c.pretty = p == "true"
	}

	defer func() {
		if rec := recover(); rec != nil {
			if w.status == 0 {
				c.outcome(500, "error", "processing", "HAPI-0000: Internal error")
			}
			log.Printf("panic: %v", rec)
		}
		s.logRequest(c, start)
	}()

	if tooBig {
		c.outcome(413, "error", "too-costly", "HAPI-1997: Request body too large")
		return
	}
	s.route(c)
}

func wantsXML(r *http.Request, q url.Values) bool {
	switch f := strings.ToLower(q.Get("_format")); {
	case f == "xml" || strings.Contains(f, "fhir+xml") || f == "text/xml" || f == "application/xml":
		return true
	case f != "":
		return false
	}
	a := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(a, "xml") && !strings.Contains(a, "json") && !strings.Contains(a, "text/html")
}

func (s *fhirServer) logRequest(c *reqCtx, start time.Time) {
	r := c.r
	ip, port, _ := net.SplitHostPort(r.RemoteAddr)
	_, dport, _ := net.SplitHostPort(r.Context().Value(http.LocalAddrContextKey).(net.Addr).String())
	hdr := map[string]string{}
	for k, v := range r.Header {
		if len(hdr) < 64 {
			hdr[k] = strings.Join(v, ", ")
		}
	}
	e := map[string]any{
		"eventid": "fhir.request", "protocol": "fhir", "conn": r.Context().Value(connKey),
		"src_ip": ip, "src_port": atoi(port), "dst_port": atoi(dport),
		"tls": r.TLS != nil, "method": r.Method, "uri": r.RequestURI, "host": r.Host,
		"proto": r.Proto, "user_agent": r.UserAgent(), "headers": hdr,
		"status": c.w.status, "resp_bytes": c.w.n,
		"duration_ms": time.Since(start).Milliseconds(),
		"interaction": c.interaction, "resource_type": c.rtype, "body_len": len(c.body),
	}
	if r.TLS != nil {
		e["sni"] = r.TLS.ServerName
		e["tls_version"] = fmt.Sprintf("0x%04x", r.TLS.Version)
	}
	if a := r.Header.Get("Authorization"); a != "" {
		e["authorization"] = a
	}
	if len(c.body) > 0 {
		b := c.body
		if len(b) > *logBody {
			b = b[:*logBody]
			e["body_truncated"] = true
		}
		e["body_b64"] = base64.StdEncoding.EncodeToString(b)
	}
	// Canary: a seeded MRN showing up in a request ties it to an earlier harvest.
	hay := r.RequestURI + "\n" + string(c.body)
	if u, err := url.QueryUnescape(r.RequestURI); err == nil {
		hay += "\n" + u
	}
	if hits := s.st.canaryHits(hay); len(hits) > 0 {
		e["canary_mrns"] = hits
	}
	s.log.write(e)
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// ---------- routing ----------

func (s *fhirServer) route(c *reqCtx) {
	r := c.r
	path := r.URL.Path
	if path != *basePath && !strings.HasPrefix(path, *basePath+"/") {
		c.interaction = "non-fhir"
		springError(c.w, 404, path)
		return
	}
	rest := strings.Trim(strings.TrimPrefix(path, *basePath), "/")
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, "/")
	}
	m := r.Method
	if m == http.MethodHead {
		m = http.MethodGet
	}

	if len(parts) == 0 {
		switch {
		case m == "GET" && c.q.Get("_getpages") != "":
			c.interaction = "page"
			s.page(c)
		case m == "POST":
			c.interaction = "transaction"
			s.transaction(c)
		case m == "OPTIONS":
			c.interaction = "capabilities"
			s.metadata(c)
		default:
			c.interaction = "base"
			c.outcome(400, "error", "processing", msgBaseURL)
		}
		return
	}

	p0 := parts[0]
	if p0 == "metadata" && len(parts) == 1 && m == "GET" {
		c.interaction = "capabilities"
		s.metadata(c)
		return
	}
	if strings.HasPrefix(p0, "$") {
		c.interaction = "operation:" + p0
		s.systemOp(c, p0)
		return
	}
	if !typeSet[p0] {
		c.interaction = "unknown-type"
		c.outcome(404, "error", "processing", fmt.Sprintf(msgUnknownType, p0, strings.Join(r4Types, ", ")))
		return
	}
	c.rtype = p0

	switch {
	case len(parts) == 1 && m == "GET":
		c.interaction = "search-type"
		s.search(c, p0, c.q)
	case len(parts) == 1 && m == "POST":
		c.interaction = "create"
		s.create(c, p0)
	case len(parts) == 2 && parts[1] == "_search" && m == "POST":
		c.interaction = "search-type"
		form, _ := url.ParseQuery(string(c.body))
		for k, v := range c.q {
			form[k] = append(form[k], v...)
		}
		s.search(c, p0, form)
	case len(parts) == 2 && parts[1] == "_history" && m == "GET":
		c.interaction = "history-type"
		s.historyType(c, p0)
	case len(parts) == 2 && strings.HasPrefix(parts[1], "$"):
		c.interaction = "operation:" + parts[1]
		s.typeOp(c, p0, parts[1])
	case len(parts) == 2:
		s.instance(c, p0, parts[1], m)
	case len(parts) == 3 && parts[2] == "_history" && m == "GET":
		c.interaction = "history-instance"
		s.historyInstance(c, p0, parts[1])
	case len(parts) == 3 && strings.HasPrefix(parts[2], "$"):
		c.interaction = "operation:" + parts[2]
		s.instanceOp(c, p0, parts[1], parts[2])
	case len(parts) == 4 && parts[2] == "_history" && m == "GET":
		c.interaction = "vread"
		s.vread(c, p0, parts[1], parts[3])
	default:
		c.interaction = "unsupported"
		s.unknownOp(c)
	}
}

func (s *fhirServer) unknownOp(c *reqCtx) {
	path := strings.Trim(strings.TrimPrefix(c.r.URL.Path, *basePath), "/")
	var ps []string
	for k, v := range c.q {
		ps = append(ps, k+"="+strings.Join(v, ","))
	}
	sort.Strings(ps)
	c.outcome(400, "error", "processing", fmt.Sprintf(msgUnknownOp, c.r.Method, path, "["+strings.Join(ps, ", ")+"]"))
}

// ---------- interactions ----------

func (s *fhirServer) metadata(c *reqCtx) {
	var resources []any
	for _, t := range r4Types {
		ro := obj{
			{"type", t},
			{"profile", "http://hl7.org/fhir/StructureDefinition/" + t},
			{"interaction", []any{obj{{"code", "read"}}, obj{{"code", "vread"}}, obj{{"code", "update"}},
				obj{{"code", "patch"}}, obj{{"code", "delete"}}, obj{{"code", "history-instance"}},
				obj{{"code", "history-type"}}, obj{{"code", "create"}}, obj{{"code", "search-type"}}}},
			{"versioning", "versioned-update"},
			{"readHistory", true},
			{"updateCreate", true},
			{"conditionalCreate", true},
			{"conditionalRead", "full-support"},
			{"conditionalUpdate", true},
			{"conditionalDelete", "multiple"},
			{"searchInclude", []any{"*"}},
			{"searchRevInclude", []any{"*"}},
		}
		var sp []any
		names := []string{"_id", "_lastUpdated", "_profile", "_security", "_source", "_tag"}
		if t == "Patient" {
			names = append(names, patientParams[2:]...)
		}
		for _, n := range names {
			typ := "token"
			switch n {
			case "_lastUpdated", "birthdate":
				typ = "date"
			case "_profile", "_source":
				typ = "uri"
			case "address", "address-city", "address-postalcode", "address-state", "family", "given", "name":
				typ = "string"
			}
			sp = append(sp, obj{{"name", n}, {"type", typ}})
		}
		ro = append(ro, kv{"searchParam", sp})
		if t == "Patient" || t == "Group" {
			ro = append(ro, kv{"operation", []any{
				obj{{"name", "everything"}, {"definition", "http://hl7.org/fhir/OperationDefinition/Patient-everything"}},
				obj{{"name", "export"}, {"definition", "http://hl7.org/fhir/uv/bulkdata/OperationDefinition/" + strings.ToLower(t) + "-export"}}}})
		}
		resources = append(resources, ro)
	}
	cs := obj{
		{"resourceType", "CapabilityStatement"},
		{"id", c.r.Host},
		{"name", "RestServer"},
		{"status", "active"},
		{"date", fhirTime(time.Now())},
		{"publisher", "Not provided"},
		{"kind", "instance"},
		{"software", obj{{"name", "HAPI FHIR Server"}, {"version", *hapiVersion}}},
		{"implementation", obj{{"description", "HAPI FHIR R4 Server"}, {"url", c.base}}},
		{"fhirVersion", "4.0.1"},
		{"format", []any{"application/fhir+xml", "xml", "application/fhir+json", "json", "application/x-turtle", "ttl"}},
		{"patchFormat", []any{"application/fhir+json", "application/fhir+xml", "application/json-patch+json", "application/xml-patch+xml"}},
		{"rest", []any{obj{
			{"mode", "server"},
			{"resource", resources},
			{"interaction", []any{obj{{"code", "transaction"}}, obj{{"code", "batch"}}, obj{{"code", "search-system"}}, obj{{"code", "history-system"}}}},
			{"operation", []any{obj{{"name", "export"}, {"definition", "http://hl7.org/fhir/uv/bulkdata/OperationDefinition/export"}}}},
		}}},
	}
	c.send(200, cs)
}

func (s *fhirServer) search(c *reqCtx, typ string, params url.Values) {
	filters := map[string][]string{}
	for k, v := range params {
		base := strings.SplitN(k, ":", 2)[0]
		if resultParams[base] {
			continue
		}
		known := base == "_id" || base == "_lastUpdated" || base == "_tag" || base == "_profile" ||
			base == "_security" || base == "_source" || base == "_has" || base == "_text" || base == "_content"
		if typ == "Patient" {
			for _, p := range patientParams {
				known = known || p == base
			}
		} else {
			known = true // only Patient is validated
		}
		if !known {
			var valid []string
			if typ == "Patient" {
				valid = append(valid, patientParams...)
				sort.Strings(valid)
			}
			c.outcome(400, "error", "processing", fmt.Sprintf(msgUnknownParam, k, typ, strings.Join(valid, ", ")))
			return
		}
		filters[k] = v
	}
	var ids []string
	for _, e := range s.st.list(typ) {
		if typ == "Patient" {
			if !patientMatches(e.res, filters) {
				continue
			}
		} else if v, ok := filters["_id"]; ok && !contains(strings.Split(strings.Join(v, ","), ","), e.res.str("id")) {
			continue
		}
		ids = append(ids, e.res.str("id"))
	}
	self := c.base + "/" + typ
	if c.r.URL.RawQuery != "" {
		self += "?" + c.r.URL.RawQuery
	}
	count := 20
	if n, err := strconv.Atoi(params.Get("_count")); err == nil && n >= 0 {
		count = min(n, 1000)
	}
	if params.Get("_summary") == "count" {
		count = 0
	}
	s.bundle(c, typ, ids, 0, count, self, "")
}

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func (s *fhirServer) bundle(c *reqCtx, typ string, ids []string, offset, count int, self, pagesID string) {
	links := []any{obj{{"relation", "self"}, {"url", self}}}
	end := min(offset+count, len(ids))
	if count > 0 && end < len(ids) {
		if pagesID == "" {
			pagesID = s.st.saveSearch(savedSearch{typ: typ, ids: ids, self: self, created: time.Now()})
		}
		links = append(links, obj{{"relation", "next"}, {"url", fmt.Sprintf(
			"%s?_getpages=%s&_getpagesoffset=%d&_count=%d&_pretty=%t&_bundletype=searchset",
			c.base, pagesID, end, count, c.pretty)}})
	}
	if offset > 0 && pagesID != "" {
		links = append(links, obj{{"relation", "previous"}, {"url", fmt.Sprintf(
			"%s?_getpages=%s&_getpagesoffset=%d&_count=%d&_pretty=%t&_bundletype=searchset",
			c.base, pagesID, max(0, offset-count), count, c.pretty)}})
	}
	b := obj{
		{"resourceType", "Bundle"},
		{"id", uuid()},
		{"meta", obj{{"lastUpdated", fhirTime(time.Now())}}},
		{"type", "searchset"},
		{"total", len(ids)},
		{"link", links},
	}
	var entries []any
	for _, id := range ids[min(offset, len(ids)):end] {
		if e, ok := s.st.get(typ, id); ok {
			entries = append(entries, obj{{"fullUrl", c.base + "/" + typ + "/" + id},
				{"resource", e.res}, {"search", obj{{"mode", "match"}}}})
		}
	}
	if len(entries) > 0 {
		b = append(b, kv{"entry", entries})
	}
	c.send(200, b)
}

func (s *fhirServer) page(c *reqCtx) {
	id := c.q.Get("_getpages")
	ss, ok := s.st.loadSearch(id)
	if !ok {
		c.outcome(410, "error", "processing", fmt.Sprintf(msgSearchExpired, id))
		return
	}
	c.rtype = ss.typ
	off, _ := strconv.Atoi(c.q.Get("_getpagesoffset"))
	count, err := strconv.Atoi(c.q.Get("_count"))
	if err != nil || count <= 0 {
		count = 20
	}
	s.bundle(c, ss.typ, ss.ids, max(0, off), min(count, 1000), c.base+"?"+c.r.URL.RawQuery, id)
}

func (s *fhirServer) entryHeaders(c *reqCtx, typ string, e entry) {
	h := c.w.Header()
	h.Set("ETag", fmt.Sprintf(`W/"%d"`, e.version))
	h.Set("Last-Modified", e.updated.UTC().Format(http.TimeFormat))
	h.Set("Content-Location", fmt.Sprintf("%s/%s/%s/_history/%d", c.base, typ, e.res.str("id"), e.version))
}

func (s *fhirServer) instance(c *reqCtx, typ, id, m string) {
	switch m {
	case "GET":
		c.interaction = "read"
		e, ok := s.st.get(typ, id)
		if when, gone := s.st.isGone(typ, id); gone {
			c.outcome(410, "error", "processing", fmt.Sprintf(msgGone, typ, id, fhirTime(when)))
			return
		}
		if !ok {
			c.outcome(404, "error", "processing", fmt.Sprintf(msgNotKnown, typ, id))
			return
		}
		s.entryHeaders(c, typ, e)
		c.send(200, e.res)
	case "PUT":
		c.interaction = "update"
		res, ok := s.parseBody(c, typ)
		if !ok {
			return
		}
		e, created, ok := s.st.put(typ, id, res, false, time.Now())
		if !ok {
			c.outcome(500, "error", "exception", "HAPI-1288: Unable to store resource")
			return
		}
		s.entryHeaders(c, typ, e)
		c.w.Header().Set("Location", fmt.Sprintf("%s/%s/%s/_history/%d", c.base, typ, id, e.version))
		status := 200
		if created {
			status = 201
		}
		c.send(status, e.res)
	case "PATCH":
		c.interaction = "patch"
		e, ok := s.st.get(typ, id)
		if !ok {
			c.outcome(404, "error", "processing", fmt.Sprintf(msgNotKnown, typ, id))
			return
		}
		e, _, _ = s.st.put(typ, id, e.res, false, time.Now())
		s.entryHeaders(c, typ, e)
		c.send(200, e.res)
	case "DELETE":
		c.interaction = "delete"
		t0 := time.Now()
		if _, ok := s.st.get(typ, id); !ok {
			c.outcome(404, "error", "processing", fmt.Sprintf(msgNotKnown, typ, id))
			return
		}
		s.st.del(typ, id) // seed data is only hidden for -retain, then reappears
		c.outcome(200, "information", "informational", fmt.Sprintf(msgDeleted, 8+time.Since(t0).Milliseconds()))
	default:
		c.interaction = "unsupported"
		s.unknownOp(c)
	}
}

func (s *fhirServer) parseBody(c *reqCtx, typ string) (obj, bool) {
	ct := strings.ToLower(c.r.Header.Get("Content-Type"))
	if strings.Contains(ct, "xml") {
		// Not parsed; accepted as an empty resource so the attacker sees success.
		return obj{{"resourceType", typ}}, true
	}
	v, err := decodeOrdered(c.body)
	if err != nil {
		c.outcome(400, "error", "processing", fmt.Sprintf(msgParseFail, err.Error()))
		return nil, false
	}
	o, ok := v.(obj)
	if !ok {
		c.outcome(400, "error", "processing", fmt.Sprintf(msgParseFail, "Content does not appear to be FHIR JSON, first non-whitespace character was not '{'"))
		return nil, false
	}
	if rt := o.str("resourceType"); rt != typ {
		c.outcome(400, "error", "processing", fmt.Sprintf(msgWrongType, typ, rt))
		return nil, false
	}
	return o, true
}

func (s *fhirServer) create(c *reqCtx, typ string) {
	res, ok := s.parseBody(c, typ)
	if !ok {
		return
	}
	e, _, ok := s.st.put(typ, "", res, false, time.Now())
	if !ok {
		c.outcome(500, "error", "exception", "HAPI-1288: Unable to store resource")
		return
	}
	s.entryHeaders(c, typ, e)
	c.w.Header().Set("Location", fmt.Sprintf("%s/%s/%s/_history/%d", c.base, typ, e.res.str("id"), e.version))
	c.send(201, e.res)
}

func (s *fhirServer) historyBundle(c *reqCtx, typ string, es []entry) {
	var entries []any
	for _, e := range es {
		id := e.res.str("id")
		entries = append(entries, obj{{"fullUrl", c.base + "/" + typ + "/" + id}, {"resource", e.res},
			{"request", obj{{"method", "POST"}, {"url", typ}}},
			{"response", obj{{"status", "201 Created"}, {"etag", fmt.Sprintf(`W/"%d"`, e.version)}}}})
		if len(entries) >= 20 {
			break
		}
	}
	b := obj{{"resourceType", "Bundle"}, {"id", uuid()}, {"meta", obj{{"lastUpdated", fhirTime(time.Now())}}},
		{"type", "history"}, {"total", len(es)},
		{"link", []any{obj{{"relation", "self"}, {"url", c.base + "/" + strings.Trim(strings.TrimPrefix(c.r.URL.Path, *basePath), "/")}}}}}
	if len(entries) > 0 {
		b = append(b, kv{"entry", entries})
	}
	c.send(200, b)
}

func (s *fhirServer) historyType(c *reqCtx, typ string) { s.historyBundle(c, typ, s.st.list(typ)) }

func (s *fhirServer) historyInstance(c *reqCtx, typ, id string) {
	e, ok := s.st.get(typ, id)
	if !ok {
		c.outcome(404, "error", "processing", fmt.Sprintf(msgNotKnown, typ, id))
		return
	}
	s.historyBundle(c, typ, []entry{e})
}

func (s *fhirServer) vread(c *reqCtx, typ, id, vid string) {
	e, ok := s.st.get(typ, id)
	if !ok {
		c.outcome(404, "error", "processing", fmt.Sprintf(msgNotKnown, typ, id))
		return
	}
	if vid != strconv.Itoa(e.version) {
		c.outcome(404, "error", "processing", fmt.Sprintf(msgVersionGone, vid, typ, id))
		return
	}
	s.entryHeaders(c, typ, e)
	c.send(200, e.res)
}

func (s *fhirServer) instanceOp(c *reqCtx, typ, id, op string) {
	switch {
	case typ == "Patient" && op == "$everything":
		if _, ok := s.st.get(typ, id); !ok {
			c.outcome(404, "error", "processing", fmt.Sprintf(msgNotKnown, typ, id))
			return
		}
		s.bundle(c, typ, []string{id}, 0, 20, c.base+"/"+strings.Trim(strings.TrimPrefix(c.r.RequestURI, *basePath), "/"), "")
	case typ == "Group" && op == "$export":
		s.startExport(c)
	default:
		s.unknownOp(c)
	}
}

func (s *fhirServer) typeOp(c *reqCtx, typ, op string) {
	if typ == "Patient" && op == "$export" {
		s.startExport(c)
		return
	}
	s.unknownOp(c)
}

func (s *fhirServer) systemOp(c *reqCtx, op string) {
	switch op {
	case "$export":
		s.startExport(c)
	case "$export-poll-status":
		job := c.q.Get("_jobId")
		s.st.mu.Lock()
		started, ok := s.st.jobs[job]
		s.st.mu.Unlock()
		if !ok {
			c.outcome(404, "error", "processing", fmt.Sprintf(msgUnknownJob, job))
			return
		}
		// The job never finishes; clients keep polling and we keep logging.
		c.headers()
		c.w.Header().Set("X-Progress", "Build in progress - Status set to IN_PROGRESS at "+fhirTime(started))
		c.w.Header().Set("Retry-After", "120")
		c.w.WriteHeader(202)
	default:
		s.unknownOp(c)
	}
}

func (s *fhirServer) startExport(c *reqCtx) {
	c.interaction = "bulk-export"
	job := uuid()
	s.st.mu.Lock()
	s.st.jobs[job] = time.Now()
	s.st.mu.Unlock()
	c.headers()
	c.w.Header().Set("Content-Location", c.base+"/$export-poll-status?_jobId="+job)
	c.outcome(202, "information", "informational", "Bulk export job has been submitted, please poll the status URL to find out the job status.")
}

func (s *fhirServer) transaction(c *reqCtx) {
	v, err := decodeOrdered(c.body)
	b, ok := v.(obj)
	if err != nil || !ok || b.str("resourceType") != "Bundle" {
		msg := "Content does not appear to be a Bundle"
		if err != nil {
			msg = err.Error()
		}
		c.outcome(400, "error", "processing", fmt.Sprintf(msgParseFail, msg))
		return
	}
	btype := b.str("type")
	respType := "transaction-response"
	if btype == "batch" {
		respType = "batch-response"
		c.interaction = "batch"
	}
	var out []any
	for _, raw := range b.arr("entry") {
		en, _ := raw.(obj)
		res, _ := en.get("resource").(obj)
		req, _ := en.get("request").(obj)
		method := strings.ToUpper(req.str("method"))
		typ := res.str("resourceType")
		if res == nil || !typeSet[typ] || (method != "POST" && method != "PUT") {
			out = append(out, obj{{"response", obj{{"status", "200 OK"}}}})
			continue
		}
		id := ""
		if method == "PUT" {
			parts := strings.Split(strings.SplitN(req.str("url"), "?", 2)[0], "/")
			id = parts[len(parts)-1]
		}
		e, created, ok := s.st.put(typ, id, res, false, time.Now())
		if !ok {
			c.outcome(500, "error", "exception", "HAPI-1288: Unable to store resource")
			return
		}
		status := "200 OK"
		if created {
			status = "201 Created"
		}
		out = append(out, obj{{"response", obj{{"status", status},
			{"location", fmt.Sprintf("%s/%s/_history/%d", typ, e.res.str("id"), e.version)},
			{"etag", strconv.Itoa(e.version)}, {"lastModified", fhirTime(e.updated)}}}})
		if len(out) >= 500 {
			break
		}
	}
	resp := obj{{"resourceType", "Bundle"}, {"id", uuid()}, {"type", respType},
		{"link", []any{obj{{"relation", "self"}, {"url", c.base}}}}}
	if len(out) > 0 {
		resp = append(resp, kv{"entry", out})
	}
	c.send(200, resp)
}
