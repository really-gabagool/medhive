// HL7 v2 / MLLP side. Shares the patient store with the FHIR side:
//   - ADT registrations/updates (A01, A04, A05, A08, A28, A31) create or
//     update Patients that then show up over FHIR.
//   - PDQ queries (QBP^Q22) are answered with RSP^K22 from the same patients.
//   - Everything else gets a correct ACK.
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	sb = 0x0B // MLLP start block
	eb = 0x1C // MLLP end block
	cr = 0x0D
)

// ---------- parsing ----------

type hl7msg struct {
	fieldSep, compSep, repSep byte
	sendApp, sendFac          string
	recvApp, recvFac          string
	msgType, trigger, ctrlID  string
	processingID, version     string
	segs                      map[string][][]string // segment ID -> occurrences -> fields (f[n] = SEG-n)
	order                     []string
	rawSegs                   map[string]string
}

func parseHL7(payload []byte) (m hl7msg, ok bool) {
	payload = bytes.TrimLeft(payload, "\r\n\t ")
	if len(payload) < 8 || !bytes.HasPrefix(payload, []byte("MSH")) {
		return m, false
	}
	m.fieldSep = payload[3]
	enc := payload[4:]
	i := bytes.IndexByte(enc, m.fieldSep)
	if i < 1 {
		return m, false
	}
	m.compSep = enc[0]
	m.repSep = '~'
	if i >= 2 {
		m.repSep = enc[1]
	}
	m.segs = map[string][][]string{}
	m.rawSegs = map[string]string{}
	lines := strings.FieldsFunc(string(payload), func(r rune) bool { return r == '\r' || r == '\n' })
	for n, line := range lines {
		line = strings.TrimSpace(line)
		if len(line) < 3 || n > 200 {
			continue
		}
		id := line[:3]
		f := strings.Split(line, string(m.fieldSep))
		if id == "MSH" {
			// MSH-1 is the separator itself, so shift: f2[n] = MSH-n
			f = append([]string{"MSH", string(m.fieldSep)}, f[1:]...)
		}
		m.segs[id] = append(m.segs[id], f)
		m.order = append(m.order, clean(id, 3))
		if _, seen := m.rawSegs[id]; !seen {
			m.rawSegs[id] = line
		}
	}
	h := m.seg("MSH")
	m.sendApp, m.sendFac = fld(h, 3), fld(h, 4)
	m.recvApp, m.recvFac = fld(h, 5), fld(h, 6)
	typ := strings.Split(fld(h, 9), string(m.compSep))
	m.msgType = typ[0]
	if len(typ) > 1 {
		m.trigger = typ[1]
	}
	m.ctrlID = fld(h, 10)
	m.processingID = fld(h, 11)
	m.version = fld(h, 12)
	return m, true
}

func (m hl7msg) seg(id string) []string {
	if s := m.segs[id]; len(s) > 0 {
		return s[0]
	}
	return nil
}

func fld(f []string, n int) string {
	if n < len(f) {
		return f[n]
	}
	return ""
}

// comp returns component c (1-based) of the first repetition of a field.
func (m hl7msg) comp(field string, c int) string {
	rep := strings.SplitN(field, string(m.repSep), 2)[0]
	parts := strings.Split(rep, string(m.compSep))
	if c-1 < len(parts) {
		return parts[c-1]
	}
	return ""
}

// clean strips delimiters and control characters before echoing, and caps length.
func clean(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`|^~\&`, r) {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= max {
			break
		}
	}
	return b.String()
}

// ---------- building replies ----------

var hl7Seq uint64

func hl7CtrlID() string {
	n := atomic.AddUint64(&hl7Seq, 1)
	return time.Now().Format("20060102150405") + fmt.Sprintf("%04d", n%10000)
}

func (m hl7msg) ver() string {
	if v := clean(m.version, 8); v != "" {
		return v
	}
	return "2.5.1"
}

func (m hl7msg) replyMSH(typ string) string {
	pid := clean(m.processingID, 3)
	if pid == "" {
		pid = "P"
	}
	return strings.Join([]string{"MSH", `^~\&`, *hl7App, *hl7Facility,
		clean(m.sendApp, 40), clean(m.sendFac, 40),
		time.Now().Format("20060102150405-0700"), "", typ, hl7CtrlID(), pid, m.ver()}, "|")
}

func frame(segs []string) []byte {
	body := strings.Join(segs, "\r") + "\r"
	return append(append([]byte{sb}, body...), eb, cr)
}

func buildACK(m hl7msg, code, text string) []byte {
	trig := clean(m.trigger, 3)
	typ := "ACK"
	if trig != "" {
		typ = "ACK^" + trig
		if m.ver() >= "2.4" {
			typ += "^ACK"
		}
	}
	segs := []string{m.replyMSH(typ), "MSA|" + code + "|" + clean(m.ctrlID, 40)}
	if code != "AA" && text != "" {
		segs = append(segs, "ERR||||E|||"+text)
	}
	return frame(segs)
}

// ---------- patient <-> PID ----------

func hl7Date(fhir string) string { return strings.ReplaceAll(fhir, "-", "") }

func fhirDate(hl7 string) string {
	d := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, hl7)
	if len(d) >= 8 {
		return d[:4] + "-" + d[4:6] + "-" + d[6:8]
	}
	return ""
}

var sexToGender = map[string]string{"M": "male", "F": "female", "O": "other", "U": "unknown", "A": "other"}
var genderToSex = map[string]string{"male": "M", "female": "F", "other": "O", "unknown": "U"}

// pidSegment renders a stored Patient as an HL7 PID segment.
func pidSegment(setID int, p obj) string {
	var mrn, family, given, middle, phone string
	if ids := p.arr("identifier"); len(ids) > 0 {
		if io, ok := ids[0].(obj); ok {
			mrn = io.str("value")
		}
	}
	if ns := p.arr("name"); len(ns) > 0 {
		if no, ok := ns[0].(obj); ok {
			family = no.str("family")
			g := no.arr("given")
			if len(g) > 0 {
				given, _ = g[0].(string)
			}
			if len(g) > 1 {
				middle, _ = g[1].(string)
			}
		}
	}
	if ts := p.arr("telecom"); len(ts) > 0 {
		if to, ok := ts[0].(obj); ok {
			phone = to.str("value")
		}
	}
	addr := ""
	if as := p.arr("address"); len(as) > 0 {
		if ao, ok := as[0].(obj); ok {
			line := ""
			if l := ao.arr("line"); len(l) > 0 {
				line, _ = l[0].(string)
			}
			addr = strings.Join([]string{clean(line, 60), "", clean(ao.str("city"), 40), clean(ao.str("state"), 10),
				clean(ao.str("postalCode"), 10), "USA"}, "^")
		}
	}
	f := make([]string, 14)
	f[0] = "PID"
	f[1] = strconv.Itoa(setID)
	f[3] = clean(mrn, 20) + "^^^" + clean(*hl7Facility, 20) + "^MR"
	f[5] = clean(family, 40) + "^" + clean(given, 40) + "^" + clean(middle, 20)
	f[7] = hl7Date(p.str("birthDate"))
	f[8] = genderToSex[p.str("gender")]
	f[11] = addr
	f[13] = clean(phone, 30)
	return strings.TrimRight(strings.Join(f, "|"), "|")
}

// patientFromPID turns a PID segment into a FHIR Patient (attacker-supplied data).
func patientFromPID(m hl7msg, pid []string) (obj, string) {
	mrn := clean(m.comp(fld(pid, 3), 1), 40)
	p := obj{}
	if mrn != "" {
		p = append(p, kv{"identifier", []any{obj{{"use", "usual"},
			{"type", obj{{"coding", []any{obj{{"system", "http://terminology.hl7.org/CodeSystem/v2-0203"}, {"code", "MR"}, {"display", "Medical Record Number"}}}}}},
			{"system", *mrnSystem}, {"value", mrn}}}})
	}
	p = append(p, kv{"active", true})
	family, given, middle := clean(m.comp(fld(pid, 5), 1), 60), clean(m.comp(fld(pid, 5), 2), 60), clean(m.comp(fld(pid, 5), 3), 30)
	if family != "" || given != "" {
		n := obj{{"use", "official"}}
		if family != "" {
			n = append(n, kv{"family", family})
		}
		var gs []any
		for _, g := range []string{given, middle} {
			if g != "" {
				gs = append(gs, g)
			}
		}
		if len(gs) > 0 {
			n = append(n, kv{"given", gs})
		}
		p = append(p, kv{"name", []any{n}})
	}
	if ph := clean(m.comp(fld(pid, 13), 1), 30); ph != "" {
		p = append(p, kv{"telecom", []any{obj{{"system", "phone"}, {"value", ph}, {"use", "home"}}}})
	}
	if g, ok := sexToGender[strings.ToUpper(clean(fld(pid, 8), 1))]; ok {
		p = append(p, kv{"gender", g})
	}
	if d := fhirDate(fld(pid, 7)); d != "" {
		p = append(p, kv{"birthDate", d})
	}
	a := fld(pid, 11)
	if street := clean(m.comp(a, 1), 80); street != "" {
		ao := obj{{"use", "home"}, {"line", []any{street}}}
		for _, x := range []struct {
			k string
			c int
		}{{"city", 3}, {"state", 4}, {"postalCode", 5}, {"country", 6}} {
			if v := clean(m.comp(a, x.c), 40); v != "" {
				ao = append(ao, kv{x.k, v})
			}
		}
		p = append(p, kv{"address", []any{ao}})
	}
	return p, mrn
}

// ---------- message handling ----------

var adtTriggers = map[string]bool{"A01": true, "A04": true, "A05": true, "A08": true, "A28": true, "A31": true}

type hl7Server struct {
	st  *store
	log *jlog
}

// handleMessage returns the reply and adds details to the log event.
func (h *hl7Server) handleMessage(payload []byte, e map[string]any) []byte {
	m, ok := parseHL7(payload)
	if !ok {
		e["hl7_valid"] = false
		return buildACK(hl7msg{}, "AR", "Message header (MSH) not found")
	}
	e["msh"] = map[string]string{
		"sending_app": m.sendApp, "sending_facility": m.sendFac,
		"receiving_app": m.recvApp, "receiving_facility": m.recvFac,
		"message_type": m.msgType, "trigger": m.trigger,
		"control_id": m.ctrlID, "processing_id": m.processingID, "version": m.version,
	}
	e["segments"] = m.order
	if m.ctrlID == "" || m.msgType == "" {
		e["hl7_valid"] = false
		return buildACK(m, "AR", "Required field missing")
	}
	e["hl7_valid"] = true

	switch {
	case m.msgType == "ADT" && adtTriggers[m.trigger]:
		pid := m.seg("PID")
		if pid == nil {
			return buildACK(m, "AE", "Required segment PID missing")
		}
		res, mrn := patientFromPID(m, pid)
		id := ""
		if mrn != "" {
			id = h.st.findByMRN(mrn)
		}
		ent, created, ok := h.st.put("Patient", id, res, false, time.Now())
		if !ok {
			return buildACK(m, "AE", "Unable to store message")
		}
		e["fhir_patient_id"] = ent.res.str("id")
		e["fhir_patient_created"] = created
		return buildACK(m, "AA", "")

	case m.msgType == "QBP" && m.trigger == "Q22":
		return h.pdq(m, e)
	}
	return buildACK(m, "AA", "")
}

// pdq answers an IHE PDQ query (QBP^Q22) with RSP^K22.
func (h *hl7Server) pdq(m hl7msg, e map[string]any) []byte {
	qpd := m.seg("QPD")
	tag := clean(fld(qpd, 2), 40)
	params := map[string][]string{}
	for _, rep := range strings.Split(fld(qpd, 3), string(m.repSep)) {
		kv := strings.SplitN(rep, string(m.compSep), 2)
		if len(kv) != 2 || kv[1] == "" {
			continue
		}
		key, val := strings.TrimPrefix(kv[0], "@"), kv[1]
		switch key {
		case "PID.3", "PID.3.1":
			params["identifier"] = append(params["identifier"], val)
		case "PID.5.1", "PID.5.1.1":
			params["family"] = append(params["family"], val)
		case "PID.5.2":
			params["given"] = append(params["given"], val)
		case "PID.7", "PID.7.1":
			params["birthdate"] = append(params["birthdate"], fhirDate(val))
		case "PID.8":
			params["gender"] = append(params["gender"], sexToGender[strings.ToUpper(val)])
		case "PID.11.3":
			params["address-city"] = append(params["address-city"], val)
		case "PID.11.5":
			params["address-postalcode"] = append(params["address-postalcode"], val)
		case "PID.13", "PID.13.1":
			params["phone"] = append(params["phone"], val)
		}
	}
	e["pdq_params"] = params
	limit := 20
	if n, err := strconv.Atoi(strings.SplitN(fld(m.seg("RCP"), 2), string(m.compSep), 2)[0]); err == nil && n > 0 {
		limit = min(n, 100)
	}
	typ := "RSP^K22"
	if m.ver() >= "2.4" {
		typ += "^RSP_K21"
	}
	// Echo QPD rebuilt from cleaned pieces, never raw attacker bytes.
	var reps []string
	for _, rep := range strings.Split(fld(qpd, 3), string(m.repSep)) {
		if kv := strings.SplitN(rep, string(m.compSep), 2); len(kv) == 2 {
			reps = append(reps, clean(kv[0], 20)+"^"+clean(kv[1], 60))
		}
		if len(reps) >= 20 {
			break
		}
	}
	qpdEcho := "QPD|" + clean(m.comp(fld(qpd, 1), 1), 40) + "|" + tag + "|" + strings.Join(reps, "~")
	if len(params) == 0 {
		return frame([]string{m.replyMSH(typ), "MSA|AE|" + clean(m.ctrlID, 40),
			"ERR||QPD^1^3|101^Required field missing^HL70357|E", "QAK|" + tag + "|AE", qpdEcho})
	}
	var pids []string
	for _, ent := range h.st.list("Patient") {
		if patientMatches(ent.res, params) {
			pids = append(pids, pidSegment(len(pids)+1, ent.res))
			if len(pids) >= limit {
				break
			}
		}
	}
	e["pdq_results"] = len(pids)
	status := "OK"
	if len(pids) == 0 {
		status = "NF"
	}
	segs := []string{m.replyMSH(typ), "MSA|AA|" + clean(m.ctrlID, 40),
		fmt.Sprintf("QAK|%s|%s|IHE PDQ Query|%d|%d|0", tag, status, len(pids), len(pids)), qpdEcho}
	return frame(append(segs, pids...))
}

// ---------- connection handling ----------

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	b := []byte(randID(1))
	return d + time.Duration(int64(b[0])%32)*d/32
}

func (h *hl7Server) handle(conn net.Conn) {
	defer conn.Close()
	sid := randID(12)
	start := time.Now()
	srcIP, srcPort, _ := net.SplitHostPort(conn.RemoteAddr().String())
	_, dstPort, _ := net.SplitHostPort(conn.LocalAddr().String())
	base := func(ev string) map[string]any {
		return map[string]any{"eventid": ev, "protocol": "hl7", "session": sid,
			"src_ip": srcIP, "src_port": atoi(srcPort), "dst_port": atoi(dstPort)}
	}
	h.log.write(base("hl7.session.connect"))

	var (
		total, frames int
		buf           []byte
		raw           = make([]byte, 64*1024)
		hardStop      = start.Add(*hl7MaxSession)
		reason        = "client_closed"
	)
	defer func() {
		e := base("hl7.session.closed")
		e["duration_s"] = time.Since(start).Seconds()
		e["bytes_in"] = total
		e["messages"] = frames
		e["reason"] = reason
		h.log.write(e)
	}()

	respond := func(payload []byte, framed bool) {
		frames++
		e := base("hl7.message")
		e["framed"] = framed
		e["payload_b64"] = base64.StdEncoding.EncodeToString(payload)
		if hits := h.st.canaryHits(string(payload)); len(hits) > 0 {
			e["canary_mrns"] = hits
		}
		reply := h.handleMessage(payload, e)
		if !framed {
			reply = bytes.Trim(reply, "\x0b\x1c")
		}
		h.log.write(e)
		time.Sleep(jitter(*hl7AckDelay))
		conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		conn.Write(reply)
	}

	for {
		dl := time.Now().Add(*hl7Idle)
		if dl.After(hardStop) {
			dl = hardStop
		}
		conn.SetReadDeadline(dl)
		n, err := conn.Read(raw)
		if n > 0 {
			chunk := raw[:n]
			total += n
			e := base("hl7.data")
			e["len"] = n
			e["data_b64"] = base64.StdEncoding.EncodeToString(chunk)
			h.log.write(e)
			buf = append(buf, chunk...)
			if total > *hl7MaxBytes {
				reason = "max_bytes"
				return
			}
			for {
				s := bytes.IndexByte(buf, sb)
				if s < 0 {
					break
				}
				end := bytes.Index(buf[s:], []byte{eb, cr})
				if end < 0 {
					buf = buf[s:]
					break
				}
				payload := append([]byte(nil), buf[s+1:s+end]...)
				buf = buf[s+end+2:]
				respond(payload, true)
			}
			if *hl7Lenient && len(buf) > 0 && bytes.IndexByte(buf, sb) < 0 &&
				bytes.HasPrefix(bytes.TrimLeft(buf, "\r\n "), []byte("MSH|")) {
				respond(buf, false)
				buf = nil
			}
			if len(buf) > 256*1024 {
				buf = buf[len(buf)-64*1024:]
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				reason = "idle_timeout"
				if !time.Now().Before(hardStop) {
					reason = "max_session"
				}
			} else if err.Error() != "EOF" {
				reason = "read_error"
			}
			return
		}
	}
}

func (h *hl7Server) serve(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fatalf("hl7 listen %s: %v", addr, err)
	}
	logf("HL7/MLLP listening on %s", addr)
	slots := make(chan struct{}, *maxConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); h.handle(c) }()
		default:
			c.Close()
		}
	}
}
