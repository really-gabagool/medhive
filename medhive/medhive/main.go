// medhive: a combined HL7 v2 (MLLP) + FHIR R4 (HTTP/HTTPS) medical honeypot.
// Both protocols share one in-memory patient database, so data written or
// queried through one shows up through the other. Standard library only.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// shared
	sensor   = flag.String("sensor", "medhive", "value of the sensor field in every log line")
	logPath  = flag.String("log", "/var/log/medhive/medhive.json", "JSON-lines log file")
	maxConns = flag.Int("max-conns", 256, "max simultaneous connections per listener")

	// patient data
	seedN     = flag.Int("seed-patients", 37, "number of synthetic patients")
	seedKey   = flag.String("seed-key", "", "secret that makes this sensor's patients and MRNs unique (set it!)")
	mrnSystem = flag.String("mrn-system", "urn:oid:2.16.840.1.113883.19.5.2", "identifier system for MRNs")
	locations = flag.String("patient-locations", "Springfield,IL,62701 62702 62703 62704;Chatham,IL,62629", "where fake patients live: City,ST,ZIP ZIP...;City2,ST,ZIP")
	areaCodes = flag.String("area-codes", "217", "comma-separated area codes for fake phone numbers")
	phoneExch = flag.String("phone-exchanges", "", "comma-separated 3-digit exchanges for patient phones instead of 555-01xx (use unassigned ones!)")
	canaryPh  = flag.String("canary-phones", "", "comma-separated phone numbers YOU control, given to the first patients and watched as canaries")
	maxRes    = flag.Int("max-resources", 2000, "cap on stored resources")
	maxStore  = flag.Int("max-store-mb", 64, "cap on memory used by attacker-written resources (MB)")
	retain    = flag.Duration("retain", 30*time.Minute, "how long attacker-written data stays visible")

	// organisation / website
	orgName     = flag.String("org-name", "Example General Hospital", "hospital name shown on the website and used for HL7 defaults")
	orgDomain   = flag.String("org-domain", "example.org", "domain used for staff emails on the website")
	orgStreet   = flag.String("org-street", "1200 Hospital Drive", "hospital street address (keep it fictional)")
	orgCity     = flag.String("org-city", "", "hospital city (default: first patient location)")
	orgState    = flag.String("org-state", "", "hospital state (default: first patient location)")
	orgZip      = flag.String("org-zip", "", "hospital ZIP (default: first ZIP of first patient location)")
	orgPhone    = flag.String("org-phone", "", "main phone (default: (<first area code>) 555-0100)")
	orgContact  = flag.String("org-contact", "", "optional contact shown on the Legal page for questions about the research system")
	webOn       = flag.Bool("web", true, "serve the hospital website on non-FHIR paths / hosts")
	siteDir     = flag.String("site-dir", "", "directory with custom site templates (default: built-in)")
	siteHosts   = flag.String("site-hosts", "", "comma-separated hostnames that get the website; other names get a bare 404 (bare IPs always get the site)")
	fhirHost    = flag.String("fhir-host", "", "hostname that serves FHIR (e.g. fhir.example.org); other names get the website")
	trustProxy  = flag.Bool("trust-proxy", false, "behind local nginx: take client IP/TLS/SNI from its X-Medhive-* headers (loopback only)")
	forceHTTPS  = flag.Bool("force-https", false, "with -trust-proxy: redirect plain-HTTP website requests to HTTPS (nginx-style 301)")
	publicHTTPS = flag.Int("public-https-port", 443, "HTTPS port used in redirects when behind nginx")
	redirListen = flag.String("http-redirect-listen", "", "plain HTTP address that redirects to HTTPS, e.g. :80")

	// FHIR
	httpListen  = flag.String("http-listen", ":8080", "FHIR plain HTTP address (empty to disable)")
	httpsListen = flag.String("https-listen", "", "FHIR HTTPS address, e.g. :443")
	tlsCert     = flag.String("tls-cert", "", "TLS certificate (PEM)")
	tlsKey      = flag.String("tls-key", "", "TLS key (PEM)")
	basePath    = flag.String("base", "/fhir", "FHIR base path")
	hapiVersion = flag.String("hapi-version", "8.10.0", "HAPI FHIR version to advertise")
	maxBody     = flag.Int64("max-body", 256*1024, "max FHIR request body accepted")
	logBody     = flag.Int("log-body", 64*1024, "max request body bytes written to the log")
	prettyDef   = flag.Bool("pretty", true, "pretty-print FHIR responses by default")

	// HL7
	hl7Listen     = flag.String("hl7-listen", ":2575", "comma-separated MLLP addresses, e.g. :2575,:6661 (empty to disable)")
	hl7App        = flag.String("hl7-app", "HIS_IFACE", "MSH-3 sending application in our replies")
	hl7Facility   = flag.String("hl7-facility", "", "MSH-4 sending facility in our replies (default: derived from -org-name)")
	hl7Idle       = flag.Duration("hl7-idle", 90*time.Second, "close an HL7 connection after this long idle")
	hl7MaxSession = flag.Duration("hl7-max-session", 15*time.Minute, "hard cap on an HL7 session")
	hl7MaxBytes   = flag.Int("hl7-max-bytes", 1<<20, "max bytes accepted per HL7 connection")
	hl7AckDelay   = flag.Duration("hl7-ack-delay", 40*time.Millisecond, "base delay before an HL7 reply (plus jitter)")
	hl7Lenient    = flag.Bool("hl7-lenient", false, "also answer unframed messages that start with MSH|")
)

func logf(f string, a ...any)   { log.Printf(f, a...) }
func fatalf(f string, a ...any) { log.Fatalf(f, a...) }

// ---------- shared JSON logger ----------

type jlog struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func (l *jlog) write(m map[string]any) {
	m["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
	m["sensor"] = *sensor
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.enc.Encode(m); err != nil {
		log.Printf("log write failed: %v", err)
	}
}

// facilityCode turns "Albany Regional Hospital" into "ALBANY_REGIONAL".
func facilityCode(name string) string {
	var words []string
	for _, w := range strings.FieldsFunc(strings.ToUpper(name), func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		switch w {
		case "HOSPITAL", "MEDICAL", "CENTER", "CENTRE", "THE", "OF", "HEALTH":
			continue
		}
		words = append(words, w)
	}
	code := strings.Join(words, "_")
	if code == "" {
		code = "MAIN_HOSP"
	}
	if len(code) > 20 {
		code = strings.TrimRight(code[:20], "_")
	}
	return code
}

func main() {
	flag.Parse()
	if *seedKey == "" {
		log.Printf("WARNING: -seed-key not set; MRNs will match every other default install")
	}
	if i := strings.LastIndex(*logPath, "/"); i > 0 {
		if err := os.MkdirAll((*logPath)[:i], 0750); err != nil {
			fatalf("log dir: %v", err)
		}
	}
	f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		fatalf("open log: %v", err)
	}
	lg := &jlog{enc: json.NewEncoder(f)}
	lg.enc.SetEscapeHTML(false)

	st := newStore(*maxRes, *maxStore<<20, *retain)
	locs, err := parseLocations(*locations)
	if err != nil {
		fatalf("-patient-locations: %v", err)
	}
	var codes []string
	for _, c := range strings.Split(*areaCodes, ",") {
		if c = strings.TrimSpace(c); len(c) == 3 {
			codes = append(codes, c)
		}
	}
	if len(codes) == 0 {
		fatalf("-area-codes: need at least one 3-digit code")
	}
	var pp phonePlan
	for _, x := range strings.Split(*phoneExch, ",") {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		if len(x) != 3 || x[0] < '2' || x[0] > '9' || x[1:] == "11" || onlyDigits(x) != x {
			fatalf("-phone-exchanges: %q is not a valid exchange (NXX, N=2-9, not N11)", x)
		}
		pp.exchanges = append(pp.exchanges, x)
	}
	for _, c := range strings.Split(*canaryPh, ",") {
		d := onlyDigits(c)
		if d == "" {
			continue
		}
		if len(d) == 11 && d[0] == '1' {
			d = d[1:]
		}
		if len(d) != 10 {
			fatalf("-canary-phones: %q is not a 10-digit number", c)
		}
		pp.canaries = append(pp.canaries, d)
	}
	seedPatients(st, *seedN, *seedKey, *mrnSystem, locs, codes, pp)

	org := orgInfo{Name: *orgName, Street: *orgStreet, City: *orgCity, State: *orgState, Zip: *orgZip,
		Phone: *orgPhone, Domain: *orgDomain, Contact: *orgContact, AssetVer: randID(6)}
	if org.City == "" {
		org.City = locs[0].city
	}
	if org.State == "" {
		org.State = locs[0].state
	}
	if org.Zip == "" {
		org.Zip = locs[0].zips[0]
	}
	if org.Phone == "" {
		org.Phone = "(" + codes[0] + ") 555-0100"
	}
	if *hl7Facility == "" {
		*hl7Facility = facilityCode(*orgName)
	}

	started := 0

	// HL7 listeners
	h := &hl7Server{st: st, log: lg}
	for _, a := range strings.Split(*hl7Listen, ",") {
		if a = strings.TrimSpace(a); a != "" {
			go h.serve(a)
			started++
		}
	}

	// FHIR listeners
	fs := &fhirServer{st: st, log: lg}
	hv := &hive{fhir: fs, log: lg}
	if *webOn {
		ws, err := newWebServer(lg, st, org, *siteDir, *seedKey)
		if err != nil {
			fatalf("website: %v", err)
		}
		hv.web = ws
	}
	var handler http.Handler = hv
	mk := func() *http.Server {
		return &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
			ErrorLog:          log.New(io.Discard, "", 0),
			ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
				return context.WithValue(ctx, connKey, atomic.AddUint64(&connSeq, 1))
			},
		}
	}
	serveHTTP := func(addr string, tlsOn bool) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			fatalf("listen %s: %v", addr, err)
		}
		ll := &limitListener{Listener: ln, sem: make(chan struct{}, *maxConns)}
		logf("HTTP listening on %s (tls=%v): FHIR at %s, website=%v", addr, tlsOn, *basePath, *webOn)
		if tlsOn {
			fatalf("%v", mk().ServeTLS(ll, *tlsCert, *tlsKey))
		}
		fatalf("%v", mk().Serve(ll))
	}
	if *httpsListen != "" {
		if *tlsCert == "" || *tlsKey == "" {
			fatalf("-https-listen needs -tls-cert and -tls-key")
		}
		go serveHTTP(*httpsListen, true)
		started++
	}
	if *httpListen != "" {
		go serveHTTP(*httpListen, false)
		started++
	}
	if *redirListen != "" {
		var rh http.Handler = hv
		if *httpsListen != "" {
			rh = &redirector{log: lg}
		}
		go func() {
			ln, err := net.Listen("tcp", *redirListen)
			if err != nil {
				fatalf("listen %s: %v", *redirListen, err)
			}
			srv := mk()
			srv.Handler = rh
			logf("HTTP redirect listening on %s", *redirListen)
			fatalf("%v", srv.Serve(&limitListener{Listener: ln, sem: make(chan struct{}, *maxConns)}))
		}()
		started++
	}
	if started == 0 {
		fatalf("no listeners enabled")
	}
	select {}
}
