// Hospital website: a templated, fictional hospital site served next to FHIR.
// The bait is the employee portal: logins and password resets are logged, and
// usernames of the fictional physicians listed on the site are canaries.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed site
var siteEmbed embed.FS

type orgInfo struct {
	Name, Street, City, State, Zip, Phone, Domain, Contact, AssetVer string
}

type doctor struct {
	Name, Degree, Specialty, Initials, User, Email string
	Accepting                                      bool
}

type newsItem struct{ Date, Title string }
type job struct{ Title, Dept, Shift string }

type pageData struct {
	Org      orgInfo
	Page     string
	Year     int
	Doctors  []doctor
	News     []newsItem
	Services []string
	Jobs     []job
	Msg      string
	User     string
	CSRF     string
	Locked   bool
}

type webServer struct {
	log      *jlog
	st       *store
	org      orgInfo
	pages    map[string]*template.Template
	static   fs.FS
	doctors  []doctor
	news     []newsItem
	canary   map[string]bool // fictional staff usernames/emails
	mu       sync.Mutex
	attempts map[string][]time.Time
}

var specialties = []string{"Internal Medicine", "Family Medicine", "Cardiology", "Emergency Medicine",
	"Obstetrics & Gynecology", "Pediatrics", "General Surgery", "Orthopedic Surgery", "Neurology",
	"Gastroenterology", "Pulmonology", "Oncology", "Radiology", "Anesthesiology", "Urology", "Endocrinology"}

var serviceList = []string{"Emergency Department", "Heart & Vascular", "Women & Infants", "Orthopedics",
	"Cancer Care", "Imaging & Radiology", "Laboratory Services", "Surgical Services", "Rehabilitation",
	"Behavioral Health", "Sleep Medicine", "Wound Care"}

var jobList = []job{{"Registered Nurse – Med/Surg", "Nursing", "Nights"}, {"Registered Nurse – ICU", "Critical Care", "Rotating"},
	{"Patient Care Technician", "Nursing", "Days"}, {"Radiologic Technologist", "Imaging", "Evenings"},
	{"Pharmacy Technician", "Pharmacy", "Days"}, {"Interface Analyst (HL7/FHIR)", "Information Services", "Days"},
	{"Help Desk Technician", "Information Services", "Rotating"}, {"Environmental Services Associate", "Facilities", "Evenings"}}

var newsTitles = []string{"New outpatient imaging suite now open", "Hospital earns recognition for stroke care quality",
	"Flu vaccine clinics scheduled for the season", "Volunteer program welcomes new members",
	"Updated visitor guidelines for inpatient units", "Cardiac rehabilitation program expands hours",
	"Community blood drive set for next month", "Nursing residency program accepting applications"}

func newWebServer(lg *jlog, st *store, org orgInfo, siteDir, key string) (*webServer, error) {
	var fsys fs.FS
	if siteDir != "" {
		fsys = os.DirFS(siteDir)
	} else {
		sub, err := fs.Sub(siteEmbed, "site")
		if err != nil {
			return nil, err
		}
		fsys = sub
	}
	w := &webServer{log: lg, st: st, org: org, pages: map[string]*template.Template{},
		canary: map[string]bool{}, attempts: map[string][]time.Time{}}
	for _, p := range []string{"index", "doctors", "services", "visitors", "about", "careers", "legal", "login", "forgot", "404"} {
		t, err := template.ParseFS(fsys, "layout.html", p+".html")
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", p, err)
		}
		w.pages[p] = t
	}
	st2, err := fs.Sub(fsys, "static")
	if err != nil {
		return nil, err
	}
	w.static = st2

	// deterministic staff and news, so the site is stable across restarts
	h := sha256.Sum256([]byte("medhive-web:" + key + ":" + org.Name))
	rng := rand.New(rand.NewPCG(binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:16])))
	seen := map[string]bool{}
	for len(w.doctors) < 18 {
		given := givenM[rng.IntN(len(givenM))]
		if rng.IntN(2) == 0 {
			given = givenF[rng.IntN(len(givenF))]
		}
		fam := families[rng.IntN(len(families))]
		user := strings.ToLower(given[:1] + fam)
		if seen[user] {
			continue
		}
		seen[user] = true
		deg := "MD"
		if rng.IntN(6) == 0 {
			deg = "DO"
		}
		d := doctor{Name: given + " " + fam, Degree: deg, Specialty: specialties[rng.IntN(len(specialties))],
			Initials: given[:1] + fam[:1], User: user, Email: user + "@" + org.Domain, Accepting: rng.IntN(3) != 0}
		w.doctors = append(w.doctors, d)
		w.canary[d.User] = true
		w.canary[strings.ToLower(d.Email)] = true
	}
	now := time.Now()
	perm := rng.Perm(len(newsTitles))
	for i := 0; i < 4; i++ {
		d := now.AddDate(0, 0, -(i*17 + rng.IntN(10) + 3))
		w.news = append(w.news, newsItem{d.Format("Jan 2, 2006"), newsTitles[perm[i]]})
	}
	return w, nil
}

func (w *webServer) data(page string) pageData {
	return pageData{Org: w.org, Page: page, Year: time.Now().Year(), Doctors: w.doctors, News: w.news,
		Services: serviceList, Jobs: jobList, CSRF: randID(32)}
}

func (w *webServer) render(rw http.ResponseWriter, status int, page string, d pageData) {
	h := rw.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("X-Content-Type-Options", "nosniff")
	rw.WriteHeader(status)
	if err := w.pages[page].ExecuteTemplate(rw, "layout", d); err != nil {
		logf("render %s: %v", page, err)
	}
}

func (w *webServer) tooMany(ip string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	cut := time.Now().Add(-15 * time.Minute)
	var keep []time.Time
	for _, t := range w.attempts[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	keep = append(keep, time.Now())
	if len(keep) > 50 {
		keep = keep[len(keep)-50:]
	}
	w.attempts[ip] = keep
	if len(w.attempts) > 20000 { // bound memory
		for k := range w.attempts {
			delete(w.attempts, k)
			break
		}
	}
	return len(keep) > 5
}

func (w *webServer) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &recorder{ResponseWriter: rw}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	e := map[string]any{"eventid": "web.request", "protocol": "web"}
	defer func() {
		w.logRequest(r, rec, body, e, start)
	}()

	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, "/static/"):
		rec.Header().Set("Cache-Control", "public, max-age=86400")
		http.StripPrefix("/static/", http.FileServerFS(w.static)).ServeHTTP(rec, r)
	case path == "/favicon.svg" || path == "/favicon.ico":
		rec.Header().Set("Content-Type", "image/svg+xml")
		rec.WriteHeader(200)
		io.WriteString(rec, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><rect width="40" height="40" rx="9" fill="#0b4f6c"/><path d="M16 9h8v7h7v8h-7v7h-8v-7H9v-8h7z" fill="#fff"/></svg>`)
	case path == "/robots.txt":
		rec.Header().Set("Content-Type", "text/plain; charset=utf-8")
		rec.WriteHeader(200)
		io.WriteString(rec, "User-agent: *\nDisallow: /\nDisallow: /employee/\nDisallow: /ehr/\nDisallow: /backup/\n")
	case path == "/":
		w.render(rec, 200, "index", w.data("home"))
	case path == "/doctors" || path == "/services" || path == "/visitors" || path == "/about" ||
		path == "/careers" || path == "/legal":
		p := path[1:]
		w.render(rec, 200, p, w.data(p))
	case path == "/employee/login" || path == "/employee" || path == "/employee/":
		d := w.data("login")
		http.SetCookie(rec, &http.Cookie{Name: "PORTALSESSID", Value: randID(26), Path: "/employee", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
		if r.Method == http.MethodPost {
			r.ParseForm()
			user := r.PostForm.Get("username")
			e["eventid"] = "web.login"
			e["username"] = user
			e["password"] = r.PostForm.Get("password")
			lu := strings.ToLower(strings.TrimSpace(user))
			if w.canary[lu] || w.canary[strings.SplitN(lu, "@", 2)[0]] {
				e["canary_user"] = true
			}
			time.Sleep(jitter(450 * time.Millisecond))
			if w.tooMany(ip) {
				d.Locked = true
				d.Msg = "Your account has been locked after too many failed sign-in attempts."
			} else {
				d.Msg = "Invalid username or password."
				d.User = user
			}
			e["result"] = map[bool]string{true: "locked", false: "failed"}[d.Locked]
			w.render(rec, 200, "login", d)
			return
		}
		if path != "/employee/login" {
			http.Redirect(rec, r, "/employee/login", http.StatusFound)
			return
		}
		w.render(rec, 200, "login", d)
	case path == "/employee/forgot":
		d := w.data("forgot")
		if r.Method == http.MethodPost {
			r.ParseForm()
			user := r.PostForm.Get("username")
			e["eventid"] = "web.password_reset"
			e["username"] = user
			lu := strings.ToLower(strings.TrimSpace(user))
			if w.canary[lu] || w.canary[strings.SplitN(lu, "@", 2)[0]] {
				e["canary_user"] = true
			}
			time.Sleep(jitter(300 * time.Millisecond))
			d.Msg = "If an account matches what you entered, a reset link has been sent to the email address on file."
		}
		w.render(rec, 200, "forgot", d)
	default:
		w.render(rec, 404, "404", w.data("404"))
	}
}

func (w *webServer) logRequest(r *http.Request, rec *recorder, body []byte, e map[string]any, start time.Time) {
	ip, port, _ := net.SplitHostPort(r.RemoteAddr)
	dport := ""
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		_, dport, _ = net.SplitHostPort(a.String())
	}
	hdr := map[string]string{}
	for k, v := range r.Header {
		if len(hdr) < 64 {
			hdr[k] = strings.Join(v, ", ")
		}
	}
	e["conn"] = r.Context().Value(connKey)
	e["src_ip"], e["src_port"], e["dst_port"] = ip, atoi(port), atoi(dport)
	e["tls"] = r.TLS != nil
	e["method"], e["uri"], e["host"], e["proto"] = r.Method, r.RequestURI, r.Host, r.Proto
	e["user_agent"], e["headers"] = r.UserAgent(), hdr
	e["status"], e["resp_bytes"] = rec.status, rec.n
	e["duration_ms"] = time.Since(start).Milliseconds()
	if r.TLS != nil {
		e["sni"] = r.TLS.ServerName
		e["tls_version"] = fmt.Sprintf("0x%04x", r.TLS.Version)
	}
	if len(body) > 0 {
		e["body_b64"] = base64.StdEncoding.EncodeToString(body)
	}
	if hits := w.st.canaryHits(r.RequestURI + "\n" + string(body)); len(hits) > 0 {
		e["canary_mrns"] = hits
	}
	w.log.write(e)
}

// ---------- top-level routing ----------

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

type hive struct {
	fhir http.Handler
	web  http.Handler // nil = website disabled
	log  *jlog
}

// knownHost reports whether a Host header belongs to this sensor. Names that
// aren't ours (e.g. stale DNS from a previous owner of the IP) must not get the
// hospital site.
func knownHost(host string) bool {
	if *siteHosts == "" || net.ParseIP(host) != nil || host == "" || host == "localhost" {
		return true
	}
	if *fhirHost != "" && host == strings.ToLower(*fhirHost) {
		return true
	}
	for _, h := range strings.Split(*siteHosts, ",") {
		if strings.EqualFold(strings.TrimSpace(h), host) {
			return true
		}
	}
	return false
}

func unknownHost(rw http.ResponseWriter, r *http.Request, lg *jlog) {
	start := time.Now()
	rec := &recorder{ResponseWriter: rw}
	rec.Header().Set("Content-Type", "text/html")
	rec.WriteHeader(404)
	io.WriteString(rec, "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
	ws := &webServer{log: lg, st: &store{}}
	ws.logRequest(r, rec, nil, map[string]any{"eventid": "web.request", "protocol": "web", "interaction": "unknown-host"}, start)
}

// fromProxy rewrites a request that came through the local nginx so that the
// rest of medhive sees the real client: address, port, TLS/SNI, HTTP version
// and connection. Only requests from loopback carrying nginx's headers are
// trusted; nginx overwrites (or removes) every X-Medhive-* header it forwards.
func fromProxy(r *http.Request) (*http.Request, string, bool) {
	rh, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(rh); ip == nil || !ip.IsLoopback() || r.Header.Get("X-Medhive-Remote-Addr") == "" {
		return r, "", false
	}
	get := func(k string) string { return r.Header.Get("X-Medhive-" + k) }
	r2 := r.Clone(r.Context())
	r2.RemoteAddr = net.JoinHostPort(get("Remote-Addr"), get("Remote-Port"))
	ctx := context.WithValue(r2.Context(), http.LocalAddrContextKey,
		&net.TCPAddr{IP: net.ParseIP(get("Server-Addr")), Port: atoi(get("Server-Port"))})
	if c, err := strconv.ParseUint(get("Conn"), 10, 64); err == nil {
		ctx = context.WithValue(ctx, connKey, c)
	}
	r2 = r2.WithContext(ctx)
	r2.TLS = nil
	if get("Proto") == "https" {
		ver := map[string]uint16{"TLSv1.3": tls.VersionTLS13, "TLSv1.2": tls.VersionTLS12,
			"TLSv1.1": tls.VersionTLS11, "TLSv1": tls.VersionTLS10}[get("Tls")]
		r2.TLS = &tls.ConnectionState{ServerName: get("Sni"), Version: ver, HandshakeComplete: true}
	}
	if p := get("Http-Version"); strings.HasPrefix(p, "HTTP/") {
		r2.Proto = p
	}
	if r2.Host == "" { // HTTP/2 :authority, as nginx resolved it ($host)
		if h := get("Host"); h != "" && h != "_" {
			r2.Host = h
		}
	}
	mode := get("Mode")
	for k := range r2.Header {
		if strings.HasPrefix(k, "X-Medhive-") {
			r2.Header.Del(k)
		}
	}
	return r2, mode, true
}

// defaultHost is what a redirect points to when the client sent no Host
// (nginx would use its first server_name).
func defaultHost(r *http.Request) string {
	for _, h := range strings.Split(*siteHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			return h
		}
	}
	if *fhirHost != "" {
		return *fhirHost
	}
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if h, _, err := net.SplitHostPort(a.String()); err == nil {
			return h
		}
	}
	return "localhost"
}

const nginx301 = "<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"

func redirectHTTPS(rw http.ResponseWriter, r *http.Request, lg *jlog, port int) {
	start := time.Now()
	rec := &recorder{ResponseWriter: rw}
	host := hostOnly(r.Host)
	if host == "" {
		host = defaultHost(r)
	}
	target := "https://" + host
	if port != 443 && port != 0 {
		target += ":" + strconv.Itoa(port)
	}
	rec.Header().Set("Content-Type", "text/html")
	rec.Header().Set("Location", target+r.URL.RequestURI())
	rec.WriteHeader(http.StatusMovedPermanently)
	if r.Method != http.MethodHead {
		io.WriteString(rec, nginx301)
	}
	ws := &webServer{log: lg, st: &store{}}
	ws.logRequest(r, rec, nil, map[string]any{"eventid": "web.request", "protocol": "web", "interaction": "https-redirect"}, start)
}

func (h *hive) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	proxied, mode := false, ""
	if *trustProxy {
		r, mode, proxied = fromProxy(r)
	}
	if mode == "fhir" { // nginx :8080, an exposed "HAPI": FHIR for any host
		h.fhir.ServeHTTP(rw, r)
		return
	}
	host := hostOnly(r.Host)
	if !knownHost(host) {
		unknownHost(rw, r, h.log)
		return
	}
	if proxied && *forceHTTPS && r.TLS == nil {
		redirectHTTPS(rw, r, h.log, *publicHTTPS)
		return
	}
	p := r.URL.Path
	isFHIRPath := p == *basePath || strings.HasPrefix(p, *basePath+"/")
	switch {
	case h.web == nil:
		h.fhir.ServeHTTP(rw, r)
	case *fhirHost != "" && host == strings.ToLower(*fhirHost):
		h.fhir.ServeHTTP(rw, r) // FHIR vhost: non-FHIR paths get the Spring 404
	case *fhirHost != "":
		h.web.ServeHTTP(rw, r) // any other name: the website, even for /fhir
	case isFHIRPath:
		h.fhir.ServeHTTP(rw, r)
	default:
		h.web.ServeHTTP(rw, r)
	}
}

// redirector answers plain HTTP (port 80) with a redirect to HTTPS when medhive
// listens directly (no nginx).
type redirector struct{ log *jlog }

func (rd *redirector) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if !knownHost(hostOnly(r.Host)) {
		unknownHost(rw, r, rd.log)
		return
	}
	port := 443
	if *httpsListen != "" {
		if _, p, err := net.SplitHostPort(*httpsListen); err == nil {
			port = atoi(p)
		}
	}
	redirectHTTPS(rw, r, rd.log, port)
}
